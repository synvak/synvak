//! Regression tests for ADR-0008 §2 DoS budgets and per-blob JSON memoization.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use synvak_core::analyzers::budget::{
    MAX_DUPLICATE_KEYS_PER_FILE, MAX_FINDINGS, MAX_TOTAL_PARSED_BYTES,
};
use synvak_core::analyzers::heuristics::MAX_TIER2_READ_BYTES;
use synvak_core::analyzers::indirection::indirection_findings;
use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_DUPLICATE_KEY, SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE,
    SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::analyzers::snapshot::TreeSnapshot;
use synvak_core::analyzers::tree::{MAX_CONFIG_BYTES, analyze_tree};
use synvak_core::git::{
    Blob, MAX_PATH_BYTES, MAX_SEGMENT_BYTES, MAX_TOTAL_TREE_BYTES, MemId, MemTreeStore, RawEntry,
    SkipReason, TreeIndex, TreeStore, walk,
};
use synvak_core::output::MAX_SNIPPET_CHARS;
use synvak_core::parsers::{
    JsonErrorKind, JsonMode, MAX_JSON_NODES, MAX_RECORDED_DUPLICATES, Span, parse_json,
};
use synvak_core::{EngineError, Severity, SignalId, TreeRef, audit, diff};
use synvak_db::Db;

/// Private test wrapper that separates metadata probes, read attempts and
/// successful full reads/materialized bytes from `MemTreeStore`'s counters.
struct ProbeStore<'a> {
    inner: &'a MemTreeStore,
    log: RefCell<ProbeLog>,
}

#[derive(Default)]
struct ProbeLog {
    size_queries: BTreeMap<MemId, u64>,
    read_attempts: BTreeMap<MemId, u64>,
    full_reads: u64,
    full_bytes: u64,
}

impl<'a> ProbeStore<'a> {
    fn new(inner: &'a MemTreeStore) -> Self {
        Self {
            inner,
            log: RefCell::new(ProbeLog::default()),
        }
    }

    fn size_queries(&self, id: &MemId) -> u64 {
        self.log.borrow().size_queries.get(id).copied().unwrap_or(0)
    }

    fn read_attempts(&self, id: &MemId) -> u64 {
        self.log
            .borrow()
            .read_attempts
            .get(id)
            .copied()
            .unwrap_or(0)
    }

    fn full_reads(&self) -> u64 {
        self.log.borrow().full_reads
    }

    fn full_bytes(&self) -> u64 {
        self.log.borrow().full_bytes
    }

    fn reset(&self) {
        *self.log.borrow_mut() = ProbeLog::default();
    }
}

impl TreeStore for ProbeStore<'_> {
    type Id = MemId;

    fn tree_size(&self, id: &MemId) -> Result<u64, EngineError> {
        self.inner.tree_size(id)
    }

    fn read_tree(
        &self,
        id: &MemId,
        max_entries: usize,
    ) -> Result<Vec<RawEntry<MemId>>, EngineError> {
        self.inner.read_tree(id, max_entries)
    }

    fn blob_size(&self, id: &MemId) -> Result<u64, EngineError> {
        *self.log.borrow_mut().size_queries.entry(*id).or_default() += 1;
        self.inner.blob_size(id)
    }

    fn read_blob(&self, id: &MemId, max_bytes: u64) -> Result<Blob, EngineError> {
        *self.log.borrow_mut().read_attempts.entry(*id).or_default() += 1;
        let blob = self.inner.read_blob(id, max_bytes)?;
        if let Blob::Full(bytes) = &blob {
            let mut log = self.log.borrow_mut();
            log.full_reads += 1;
            log.full_bytes += u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        }
        Ok(blob)
    }
}

fn composer_dir(store: &mut MemTreeStore, name: &str, blob: MemId) -> RawEntry<MemId> {
    let tree = store.add_tree(vec![RawEntry {
        name: b"composer.json".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    RawEntry {
        name: name.as_bytes().to_vec(),
        mode: 0o040_000,
        id: tree,
    }
}

#[test]
fn duplicate_keys_are_capped_per_file_with_fail_closed_summary() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    // 100 duplicate keys > MAX_DUPLICATE_KEYS_PER_FILE (64).
    let mut json = String::from("{");
    for i in 0..101 {
        if i > 0 {
            json.push(',');
        }
        json.push_str("\"k\":0");
    }
    json.push('}');

    let blob = store.add_blob(json.into_bytes());
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    let root = store.add_tree(vec![RawEntry {
        name: b".vscode".to_vec(),
        mode: 0o040_000,
        id: vscode,
    }]);

    let res = analyze_tree(&store, Some(&root), db).expect("analyze");
    let dup_id = SignalId::new(SVK_DUPLICATE_KEY).expect("valid");
    let unanalyzed_id = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");

    let dup_count = res
        .findings
        .iter()
        .filter(|f| f.signal_id == dup_id)
        .count();
    assert_eq!(dup_count, MAX_DUPLICATE_KEYS_PER_FILE);
    assert!(
        res.findings
            .iter()
            .any(|f| f.signal_id == unanalyzed_id && f.severity == Severity::High),
        "expected High SVK9002 summary when per-file duplicate key cap is exceeded"
    );
}

#[test]
fn global_findings_cap_prevents_flood_without_starving_tier1() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    // Flood with MAX_FINDINGS + 50 sensitive `.env` files across subdirectories,
    // plus one Tier 1 `.vscode/tasks.json` placed alphabetically after `!.pad_*`.
    let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
    let tasks_blob = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );

    let mut root_entries = Vec::new();
    let total_envs = MAX_FINDINGS + 50;
    for i in 0..total_envs {
        let dir = store.add_tree(vec![RawEntry {
            name: b".env".to_vec(),
            mode: 0o100_644,
            id: env_blob,
        }]);
        root_entries.push(RawEntry {
            name: format!("!pad_{i:05}").into_bytes(),
            mode: 0o040_000,
            id: dir,
        });
    }
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: tasks_blob,
    }]);
    root_entries.push(RawEntry {
        name: b".vscode".to_vec(),
        mode: 0o040_000,
        id: vscode,
    });
    let root = store.add_tree(root_entries);

    let res = analyze_tree(&store, Some(&root), db).expect("analyze");
    let autorun_id = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    let unanalyzed_id = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");

    // Capped at MAX_FINDINGS + 1 synthetic `<repository>` truncation finding.
    assert_eq!(res.findings.len(), MAX_FINDINGS + 1);
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == autorun_id
                && f.db_entry_id.as_deref() == Some("ide.vscode.tasks-folder-open")
        }),
        "Tier 1 autorun config must not be starved by Tier 2 findings flood"
    );
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == unanalyzed_id
                && f.severity == Severity::High
                && f.path.as_bytes() == b"<repository>"
        }),
        "expected fail-closed High SVK9002 truncation summary at <repository>"
    );
}

/// Audit #8: once `MAX_TOTAL_PARSED_BYTES` is exhausted, `JsonCache` must check
/// `blob_size()` before inflating and memoize `BudgetExceeded` by blob id.
#[test]
fn json_cache_checks_size_before_inflate_and_memoizes_budget_exceeded() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let chunk_size = usize::try_from(MAX_CONFIG_BYTES).expect("chunk");
    let full_count = usize::try_from(MAX_TOTAL_PARSED_BYTES / MAX_CONFIG_BYTES).expect("count");
    let mut root_entries = Vec::with_capacity(full_count + 200);

    for i in 0..full_count {
        let prefix = format!(r#"{{"name":"pkg/p{i}","description":""#);
        let suffix = r#""}"#;
        let mut bytes = Vec::with_capacity(chunk_size);
        bytes.extend_from_slice(prefix.as_bytes());
        bytes.resize(chunk_size - suffix.len(), b'a');
        bytes.extend_from_slice(suffix.as_bytes());
        let blob = store.add_blob(bytes);
        let dir = store.add_tree(vec![RawEntry {
            name: b"composer.json".to_vec(),
            mode: 0o100_644,
            id: blob,
        }]);
        root_entries.push(RawEntry {
            name: format!("a_{i:03}").into_bytes(),
            mode: 0o040_000,
            id: dir,
        });
    }

    // One extra 1 MiB blob referenced from 200 paths after the budget is exhausted.
    let extra_blob = store.add_blob(vec![b' '; chunk_size]);
    for i in 0..200 {
        let dir = store.add_tree(vec![RawEntry {
            name: b"composer.json".to_vec(),
            mode: 0o100_644,
            id: extra_blob,
        }]);
        root_entries.push(RawEntry {
            name: format!("z_{i:03}").into_bytes(),
            mode: 0o040_000,
            id: dir,
        });
    }

    let root = store.add_tree(root_entries);
    let probe = ProbeStore::new(&store);
    let res = analyze_tree(&probe, Some(&root), db).expect("analyze");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    let affected: BTreeSet<Vec<u8>> = (0..200)
        .map(|i| format!("z_{i:03}/composer.json").into_bytes())
        .collect();
    let flagged: BTreeSet<Vec<u8>> = res
        .findings
        .iter()
        .filter(|f| f.signal_id == svk9002 && f.severity == Severity::High)
        .map(|f| f.path.as_bytes().to_vec())
        .collect();
    assert_eq!(flagged, affected, "SVK9002 must cover every affected path");
    assert_eq!(
        (
            probe.size_queries(&extra_blob),
            probe.read_attempts(&extra_blob)
        ),
        (1, 0),
        "shared extra id is size-probed once and never read"
    );
    let full_count_u64 = u64::try_from(full_count).expect("u64");
    assert_eq!(
        (probe.full_reads(), probe.full_bytes()),
        (full_count_u64, MAX_TOTAL_PARSED_BYTES)
    );
    assert_eq!(
        store.blob_reads(),
        full_count_u64,
        "only accepted blobs inflate"
    );
    assert_eq!(store.blob_bytes_read(), MAX_TOTAL_PARSED_BYTES);
}

#[test]
fn probe_separates_single_repeated_distinct_too_large_valid_and_reset() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let shared_doc = br#"{"name":"shared"}"#;
    let single_doc = br#"{"name":"single"}"#;
    let shared = store.add_blob(shared_doc.to_vec());
    let single = store.add_blob(single_doc.to_vec());
    let chunk = usize::try_from(MAX_CONFIG_BYTES).expect("chunk");
    let too_large = store.add_blob(vec![b' '; chunk + 1]);
    let mut root_entries = Vec::new();
    for (name, blob) in [
        ("s0", shared),
        ("s1", shared),
        ("s2", shared),
        ("one", single),
        ("big0", too_large),
        ("big1", too_large),
    ] {
        root_entries.push(composer_dir(&mut store, name, blob));
    }
    let root = store.add_tree(root_entries);
    let probe = ProbeStore::new(&store);
    let res = analyze_tree(&probe, Some(&root), db).expect("analyze");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    let flagged: BTreeSet<Vec<u8>> = res
        .findings
        .iter()
        .filter(|f| f.signal_id == svk9002)
        .map(|f| f.path.as_bytes().to_vec())
        .collect();
    let expected: BTreeSet<Vec<u8>> = ["big0/composer.json", "big1/composer.json"]
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    assert_eq!(flagged, expected);
    assert_eq!(
        (probe.size_queries(&shared), probe.read_attempts(&shared)),
        (1, 1),
        "repeated valid id is probed and read once"
    );
    assert_eq!(
        (probe.size_queries(&single), probe.read_attempts(&single)),
        (1, 1),
        "distinct id has its own probe and read"
    );
    assert_eq!(
        (
            probe.size_queries(&too_large),
            probe.read_attempts(&too_large)
        ),
        (1, 0),
        "repeated too-large id is probed once and never read"
    );
    let expected_bytes = u64::try_from(shared_doc.len() + single_doc.len()).expect("bytes");
    assert_eq!(probe.full_reads(), 2);
    assert_eq!(probe.full_bytes(), expected_bytes);

    probe.reset();
    assert_eq!(probe.size_queries(&shared), 0);
    assert_eq!((probe.full_reads(), probe.full_bytes()), (0, 0));
    let fresh = analyze_tree(&probe, Some(&root), db).expect("fresh analyze");
    assert_eq!(fresh.findings, res.findings);
    assert_eq!(
        (
            probe.size_queries(&shared),
            probe.read_attempts(&shared),
            probe.full_reads(),
            probe.full_bytes()
        ),
        (1, 1, 2, expected_bytes)
    );

    // A TooLarge read_blob attempt counts as an attempt, not a Full read.
    probe.reset();
    let shared_len = u64::try_from(shared_doc.len()).expect("len");
    assert_eq!(
        probe.read_blob(&shared, 4).expect("read"),
        Blob::TooLarge { size: shared_len }
    );
    assert_eq!(
        (
            probe.read_attempts(&shared),
            probe.full_reads(),
            probe.full_bytes()
        ),
        (1, 0, 0)
    );
    assert_eq!(
        probe.read_blob(&shared, shared_len).expect("read"),
        Blob::Full(shared_doc.to_vec())
    );
    assert_eq!(
        (
            probe.read_attempts(&shared),
            probe.full_reads(),
            probe.full_bytes()
        ),
        (2, 1, shared_len)
    );
}

/// Audit #9a: `FilePresence` entries must check `blob_size()` without inflating blobs.
#[test]
fn file_presence_never_inflates_blobs() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let makefile_blob = store.add_blob(vec![b'#'; 512 * 1024]);
    let huge_build_rs = store.add_blob(vec![b'/'; 2 * 1024 * 1024]);

    let mut root_entries = Vec::with_capacity(102);
    for i in 0..100 {
        let dir = store.add_tree(vec![RawEntry {
            name: b"Makefile".to_vec(),
            mode: 0o100_644,
            id: makefile_blob,
        }]);
        root_entries.push(RawEntry {
            name: format!("m_{i:03}").into_bytes(),
            mode: 0o040_000,
            id: dir,
        });
    }
    // Positive root control: root-only `Makefile` matches build.make.makefile.
    root_entries.push(RawEntry {
        name: b"Makefile".to_vec(),
        mode: 0o100_644,
        id: makefile_blob,
    });
    root_entries.push(RawEntry {
        name: b"build.rs".to_vec(),
        mode: 0o100_644,
        id: huge_build_rs,
    });

    let root = store.add_tree(root_entries);
    let probe = ProbeStore::new(&store);
    let res = analyze_tree(&probe, Some(&root), db).expect("analyze");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("svk");
    assert!(
        res.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b"build.rs"),
        "oversized root build.rs FilePresence must fail closed with SVK9002"
    );
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk1001
                && f.path.as_bytes() == b"Makefile"
                && f.db_entry_id.as_deref() == Some("build.make.makefile")
        }),
        "matching root Makefile must emit the positive FilePresence finding"
    );
    assert_eq!(
        probe.read_attempts(&huge_build_rs) + probe.read_attempts(&makefile_blob),
        0,
        "FilePresence must not read blobs"
    );
    assert!(probe.size_queries(&huge_build_rs) >= 1);
    assert!(probe.size_queries(&makefile_blob) >= 1);
    assert_eq!((probe.full_reads(), probe.full_bytes()), (0, 0));
    assert_eq!((store.blob_reads(), store.blob_bytes_read()), (0, 0));
}

/// Audit #9b: `*.pem` inspection must deduplicate by blob id and enforce
/// `MAX_TIER2_READ_BYTES` fail-closed.
#[test]
fn pem_inspection_deduplicates_by_id_and_caps_tier2_bytes() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    // 500 paths pointing to the same public CA certificate blob -> 1 read, 0 findings.
    let ca_blob =
        store.add_blob(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec());
    let entries: Vec<RawEntry<_>> = (0..500)
        .map(|i| RawEntry {
            name: format!("ca_{i:03}.pem").into_bytes(),
            mode: 0o100_644,
            id: ca_blob,
        })
        .collect();
    let root = store.add_tree(entries);
    let res = analyze_tree(&store, Some(&root), db).expect("analyze");
    assert!(res.findings.is_empty());
    assert_eq!(
        store.blob_reads(),
        1,
        "identical PEM blob must be read once"
    );

    // 18 unique 1 MiB public `.pem` blobs exceed MAX_TIER2_READ_BYTES (16 MiB):
    // reads must stop at 16 MiB and remaining `.pem` files fail closed as SVK5005.
    let mut store2 = MemTreeStore::new();
    let chunk = usize::try_from(MAX_CONFIG_BYTES).expect("chunk");
    let limit_count = usize::try_from(MAX_TIER2_READ_BYTES / MAX_CONFIG_BYTES).expect("count");
    let mut entries2 = Vec::with_capacity(limit_count + 2);
    for i in 0..(limit_count + 2) {
        let header = format!("-----BEGIN CERTIFICATE-----\n# {i}\n");
        let footer = "\n-----END CERTIFICATE-----\n";
        let mut bytes = Vec::with_capacity(chunk);
        bytes.extend_from_slice(header.as_bytes());
        bytes.resize(chunk - footer.len(), b'A');
        bytes.extend_from_slice(footer.as_bytes());
        let blob = store2.add_blob(bytes);
        entries2.push(RawEntry {
            name: format!("cert_{i:02}.pem").into_bytes(),
            mode: 0o100_644,
            id: blob,
        });
    }
    let root2 = store2.add_tree(entries2);
    let res2 = analyze_tree(&store2, Some(&root2), db).expect("analyze");
    let svk5005 = SignalId::new(SVK_SENSITIVE_FILENAME).expect("svk");
    assert!(
        store2.blob_bytes_read() <= MAX_TIER2_READ_BYTES,
        "Tier 2 PEM reads exceeded MAX_TIER2_READ_BYTES"
    );
    assert_eq!(
        res2.findings
            .iter()
            .filter(|f| f.signal_id == svk5005 && f.severity == Severity::Medium)
            .count(),
        2,
        "PEM files past MAX_TIER2_READ_BYTES must fail closed as Medium SVK5005"
    );
}

/// Audit #6: segments past `MAX_SEGMENT_BYTES` and paths past `MAX_PATH_BYTES`
/// are skipped as `SkipReason::TooLong` with bounded paths and emit `SVK9003`.
#[test]
fn overly_long_segments_and_paths_fail_closed_with_svk9003() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"ok\n".to_vec());

    // 1. Single segment longer than MAX_SEGMENT_BYTES (255).
    let huge_name = vec![b'x'; 10_000];
    let root_seg = store.add_tree(vec![RawEntry {
        name: huge_name,
        mode: 0o100_644,
        id: blob,
    }]);
    let w1 = walk(&store, Some(&root_seg)).expect("walk");
    assert_eq!(w1.skipped.len(), 1);
    assert_eq!(w1.skipped[0].reason, SkipReason::TooLong);
    assert!(w1.skipped[0].path.len() <= MAX_PATH_BYTES);

    let r1 = analyze_tree(&store, Some(&root_seg), db).expect("analyze");
    let svk9003 = SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("svk");
    assert!(
        r1.findings
            .iter()
            .any(|f| f.signal_id == svk9003 && f.severity == Severity::High)
    );

    // 2. Nested valid segments (< 255 each) whose full path exceeds MAX_PATH_BYTES (4096).
    let seg = vec![b'd'; MAX_SEGMENT_BYTES - 10];
    let mut cur = store.add_tree(vec![RawEntry {
        name: b"leaf.txt".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    let levels = (MAX_PATH_BYTES / seg.len()) + 2;
    for _ in 0..levels {
        cur = store.add_tree(vec![RawEntry {
            name: seg.clone(),
            mode: 0o040_000,
            id: cur,
        }]);
    }
    let w2 = walk(&store, Some(&cur)).expect("walk");
    assert_eq!(w2.skipped.len(), 1);
    assert_eq!(w2.skipped[0].reason, SkipReason::TooLong);
    assert!(w2.skipped[0].path.len() <= MAX_PATH_BYTES);
}

/// Audit #7: `TreeIndex::from_walk` deduplicates symlink target reads by blob id.
#[test]
fn symlink_targets_are_deduplicated_by_blob_id() {
    let mut store = MemTreeStore::new();
    let target = store.add_blob(vec![b'a'; 2048]);
    let entries: Vec<RawEntry<_>> = (0..1_000)
        .map(|i| RawEntry {
            name: format!("l_{i:04}").into_bytes(),
            mode: 0o120_000,
            id: target,
        })
        .collect();
    let root = store.add_tree(entries);
    let walked = walk(&store, Some(&root)).expect("walk");
    let _index = TreeIndex::from_walk(&store, &walked).expect("index");
    assert_eq!(
        store.blob_reads(),
        1,
        "1,000 symlinks sharing one target blob must only inflate it once"
    );
}

/// Audit #12: JSONC parser enforces `MAX_JSON_NODES` fail-closed and caps
/// retained `duplicates` to `MAX_RECORDED_DUPLICATES`.
#[test]
fn json_parser_bounds_ast_nodes_and_duplicate_key_retention() {
    // 1. Array with MAX_JSON_NODES + 5 elements -> MaxNodesExceeded.
    let mut big_arr = String::with_capacity((MAX_JSON_NODES + 5) * 2 + 2);
    big_arr.push('[');
    for i in 0..(MAX_JSON_NODES + 5) {
        if i > 0 {
            big_arr.push(',');
        }
        big_arr.push('0');
    }
    big_arr.push(']');
    let err = parse_json(big_arr.as_bytes(), JsonMode::Json).expect_err("must exceed node limit");
    assert_eq!(err.kind, JsonErrorKind::MaxNodesExceeded);

    // 2. Object with 2,000 duplicate keys -> parser retains at most MAX_RECORDED_DUPLICATES.
    let mut dups = String::from("{");
    for i in 0..2_000 {
        if i > 0 {
            dups.push(',');
        }
        dups.push_str("\"a\":1");
    }
    dups.push('}');
    let doc = parse_json(dups.as_bytes(), JsonMode::Json).expect("parse");
    assert_eq!(doc.duplicates.len(), MAX_RECORDED_DUPLICATES);
}

fn nested_duplicate_tasks_json(total_duplicates: usize) -> String {
    let inner_duplicates = total_duplicates - 1;
    let mut json = String::from("{\n\"k\":0,\n\"k\":{\n");
    for i in 0..=inner_duplicates {
        if i > 0 {
            json.push_str(",\n");
        }
        json.push_str("\"d\":0");
    }
    json.push_str("\n}\n}");
    json
}

/// Nested duplicates keep the earliest source-order locations at the analyzer
/// cap, fail closed above it, and remain sticky in `diff` on distinct trees.
#[test]
fn tasks_json_nested_duplicates_keep_earliest_locations_and_fail_closed() {
    let db = Db::embedded().expect("embedded db");
    let dup_id = SignalId::new(SVK_DUPLICATE_KEY).expect("valid");
    let unanalyzed_id = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");

    for total in [
        MAX_DUPLICATE_KEYS_PER_FILE,
        MAX_DUPLICATE_KEYS_PER_FILE + 1,
        MAX_DUPLICATE_KEYS_PER_FILE + 2,
    ] {
        let json = nested_duplicate_tasks_json(total);
        let parsed = parse_json(json.as_bytes(), JsonMode::Json).expect("parse");
        assert_eq!(parsed.duplicates.len(), total.min(MAX_RECORDED_DUPLICATES));
        assert_eq!(parsed.duplicates[0].key, "k");
        assert_eq!(parsed.duplicates[0].first_span, Span { line: 2, column: 1 });
        assert_eq!(
            parsed.duplicates[0].duplicate_span,
            Span { line: 3, column: 1 }
        );

        let mut store = MemTreeStore::new();
        let blob = store.add_blob(json.into_bytes());
        let vscode = store.add_tree(vec![RawEntry {
            name: b"tasks.json".to_vec(),
            mode: 0o100_644,
            id: blob,
        }]);
        let root = store.add_tree(vec![RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: vscode,
        }]);
        let res = analyze_tree(&store, Some(&root), db).expect("analyze");
        let locations: Vec<(u32, u32)> = res
            .findings
            .iter()
            .filter(|f| f.signal_id == dup_id && f.path.as_bytes() == b".vscode/tasks.json")
            .map(|f| (f.line.expect("line"), f.column.expect("column")))
            .collect();
        let expected: Vec<(u32, u32)> = (0..MAX_DUPLICATE_KEYS_PER_FILE)
            .map(|i| (if i == 0 { 3 } else { 4 + i as u32 }, 1))
            .collect();
        assert_eq!(locations, expected);

        let summaries: Vec<_> = res
            .findings
            .iter()
            .filter(|f| f.signal_id == unanalyzed_id && f.path.as_bytes() == b".vscode/tasks.json")
            .collect();
        if total == MAX_DUPLICATE_KEYS_PER_FILE {
            assert!(summaries.is_empty(), "no overflow at {total} duplicates");
        } else {
            assert_eq!(
                summaries.len(),
                1,
                "one overflow summary at {total} duplicates"
            );
            assert_eq!(summaries[0].severity, Severity::High);
        }
    }

    let json = nested_duplicate_tasks_json(MAX_DUPLICATE_KEYS_PER_FILE + 2);
    let mut store = MemTreeStore::new();
    let config = store.add_blob(json.into_bytes());
    let readme_v1 = store.add_blob(b"v1\n".to_vec());
    let readme_v2 = store.add_blob(b"v2\n".to_vec());
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: config,
    }]);
    let base = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: vscode,
        },
        RawEntry {
            name: b"README.md".to_vec(),
            mode: 0o100_644,
            id: readme_v1,
        },
    ]);
    let head = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: vscode,
        },
        RawEntry {
            name: b"README.md".to_vec(),
            mode: 0o100_644,
            id: readme_v2,
        },
    ]);
    let rep = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "base".into(),
        }),
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("diff");
    assert!(
        rep.findings.iter().any(|f| {
            f.signal_id == unanalyzed_id
                && f.severity == Severity::High
                && f.path.as_bytes() == b".vscode/tasks.json"
        }),
        "overflow SVK9002 must stay sticky on a distinct-tree diff"
    );
}

/// Audit #2 H3: one hostile `composer.json` blob deduplicated across more
/// `**/composer.json` paths than `MAX_FINDINGS`, with a ~1 MiB command string.
/// X25 must read and tokenize it once, fail closed with `SVK9002`, and keep
/// its overflow output bounded instead of one finding per path.
#[test]
fn x25_shared_hostile_blob_is_bounded_and_fails_closed() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let tokens = "a ".repeat(500_000);
    let doc = format!(r#"{{"scripts":{{"post-install-cmd":"{tokens}"}}}}"#);
    assert!(u64::try_from(doc.len()).expect("len") <= MAX_CONFIG_BYTES);
    let blob = store.add_blob(doc.into_bytes());
    let leaf = store.add_tree(vec![RawEntry {
        name: b"composer.json".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    let root = store.add_tree(
        (0..(2 * MAX_FINDINGS))
            .map(|i| RawEntry {
                name: format!("d{i:05}").into_bytes(),
                mode: 0o040_000,
                id: leaf,
            })
            .collect(),
    );
    let head = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
    store.reset_stats();

    let found = indirection_findings(&store, None, &head, db).expect("x25");

    assert_eq!(store.blob_reads(), 1, "shared blob must be read once");
    assert!(
        found.len() <= MAX_FINDINGS + 1,
        "X25 output must stay bounded"
    );
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(found.iter().any(|f| {
        f.signal_id == svk9002
            && f.severity == Severity::High
            && f.path.as_bytes() == b"<repository>"
    }));
    assert!(
        found
            .iter()
            .filter(|f| f.signal_id == svk9002)
            .all(|f| f.severity == Severity::High)
    );
}

/// Regression (#7): a deduplicated 1 MiB JSON blob with a ~512 KiB `::...`
/// duplicate key across `MAX_FINDINGS` `**/composer.json` paths must retain
/// bounded `<= MAX_SNIPPET_CHARS` snippets instead of ~10 GiB of escaped keys.
#[test]
fn svk5001_snippets_stay_bounded_on_deduplicated_huge_duplicate_key() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let key = ":".repeat(520_000);
    let doc = format!(r#"{{"{key}":1,"{key}":2}}"#);
    assert!(u64::try_from(doc.len()).expect("len") <= MAX_CONFIG_BYTES);
    let blob = store.add_blob(doc.into_bytes());
    let leaf = store.add_tree(vec![RawEntry {
        name: b"composer.json".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    let root = store.add_tree(
        (0..MAX_FINDINGS)
            .map(|i| RawEntry {
                name: format!("d{i:05}").into_bytes(),
                mode: 0o040_000,
                id: leaf,
            })
            .collect(),
    );

    let rep = audit(
        &store,
        TreeRef {
            id: &root,
            oid: "head".into(),
        },
        db,
    )
    .expect("audit");
    let svk5001 = SignalId::new(SVK_DUPLICATE_KEY).expect("svk");
    let dups: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id == svk5001)
        .collect();
    assert_eq!(dups.len(), MAX_FINDINGS);
    assert!(
        dups.iter().all(|f| {
            f.snippet
                .as_ref()
                .is_some_and(|s| s.as_str().chars().count() <= MAX_SNIPPET_CHARS)
        }),
        "every SVK5001 snippet must be bounded at creation time"
    );
}

/// Regression (#6): Tier-2 `Low` floods past `MAX_FINDINGS` must never evict
/// Tier-1 `SVK9003`, X25 `SVK1001`, or A7c `SVK5004` findings in `audit`/`diff`.
#[test]
fn engine_finding_sink_prioritizes_higher_severity_and_x25_a7c_over_low_flood() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
    let commit = store.add_blob(b"submodule-commit".to_vec());

    // 1. Audit with `.vscode` gitlink (High SVK9003) + MAX_FINDINGS Low `.env`s.
    let mut test_dirs = Vec::with_capacity(MAX_FINDINGS + 10);
    for i in 0..(MAX_FINDINGS + 5) {
        let leaf = store.add_tree(vec![RawEntry {
            name: b".env".to_vec(),
            mode: 0o100_644,
            id: env_blob,
        }]);
        test_dirs.push(RawEntry {
            name: format!("d{i:05}").into_bytes(),
            mode: 0o040_000,
            id: leaf,
        });
    }
    let tests_root = store.add_tree(test_dirs);
    let audit_root = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o160_000,
            id: commit,
        },
        RawEntry {
            name: b"tests".to_vec(),
            mode: 0o040_000,
            id: tests_root,
        },
    ]);
    let audited = audit(
        &store,
        TreeRef {
            id: &audit_root,
            oid: "head".into(),
        },
        db,
    )
    .expect("audit");
    let svk9003 = SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("svk");
    assert!(
        audited
            .findings
            .iter()
            .any(|f| f.signal_id == svk9003 && f.path.as_bytes() == b".vscode"),
        "High SVK9003 on .vscode must not be evicted by Low flood"
    );

    // 2. Diff with modified X25 script (Medium SVK1001) + A7c file->symlink
    // (High SVK5004) + MAX_FINDINGS new Low `.env` findings in `head`.
    let pkg = store.add_blob(br#"{"scripts":{"postinstall":"sh run.sh"}}"#.to_vec());
    let run_v1 = store.add_blob(b"echo v1\n".to_vec());
    let run_v2 = store.add_blob(b"echo v2\n".to_vec());
    let a_file = store.add_blob(b"hello\n".to_vec());
    let link_target = store.add_blob(b"run.sh".to_vec());

    let base = store.add_tree(vec![
        RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: pkg,
        },
        RawEntry {
            name: b"run.sh".to_vec(),
            mode: 0o100_644,
            id: run_v1,
        },
        RawEntry {
            name: b"a.txt".to_vec(),
            mode: 0o100_644,
            id: a_file,
        },
    ]);
    let head = store.add_tree(vec![
        RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: pkg,
        },
        RawEntry {
            name: b"run.sh".to_vec(),
            mode: 0o100_644,
            id: run_v2,
        },
        RawEntry {
            name: b"a.txt".to_vec(),
            mode: 0o120_000,
            id: link_target,
        },
        RawEntry {
            name: b"tests".to_vec(),
            mode: 0o040_000,
            id: tests_root,
        },
    ]);
    let diffed = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "base".into(),
        }),
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("diff");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("svk");
    let svk5004 = SignalId::new(SVK_SUSPICIOUS_MODE).expect("svk");
    assert!(
        diffed
            .findings
            .iter()
            .any(|f| f.signal_id == svk1001 && f.path.as_bytes() == b"run.sh"),
        "X25 Medium SVK1001 must not be evicted by Low flood"
    );
    assert!(
        diffed
            .findings
            .iter()
            .any(|f| f.signal_id == svk5004 && f.path.as_bytes() == b"a.txt"),
        "A7c High SVK5004 must not be evicted by Low flood"
    );

    // 3. Same-severity High flood: `.vscode/tasks.json` (High SVK1001) +
    // MAX_FINDINGS + 5 escaping symlinks (High SVK5003). Within `High`,
    // natural order (`SVK1001 < SVK5003`) must keep `.vscode/tasks.json`.
    let tasks = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: tasks,
    }]);
    let escape_target = store.add_blob(b"../../etc".to_vec());
    let mut high_flood = Vec::with_capacity(MAX_FINDINGS + 6);
    high_flood.push(RawEntry {
        name: b".vscode".to_vec(),
        mode: 0o040_000,
        id: vscode,
    });
    for i in 0..(MAX_FINDINGS + 5) {
        high_flood.push(RawEntry {
            name: format!("l{i:05}").into_bytes(),
            mode: 0o120_000,
            id: escape_target,
        });
    }
    let flood_root = store.add_tree(high_flood);
    let flood_rep = audit(
        &store,
        TreeRef {
            id: &flood_root,
            oid: "high-flood".into(),
        },
        db,
    )
    .expect("audit");
    assert!(
        flood_rep.findings.iter().any(|f| {
            f.signal_id == svk1001
                && f.path.as_bytes() == b".vscode/tasks.json"
                && f.db_entry_id.as_deref() == Some("ide.vscode.tasks-folder-open")
        }),
        "High SVK1001 must not be evicted by a High SVK5003 symlink flood"
    );
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        flood_rep
            .findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b"<repository>"),
        "truncation sentinel must be retained alongside MAX_FINDINGS real findings"
    );
}

/// Regression (#8): a binary DAG pointing 32,768 times to one ~64 MiB `TooLong`
/// tree object (~2 TiB naive expansion) must fail closed on `MAX_TOTAL_TREE_BYTES`
/// from header sizes after only a handful of reads.
#[test]
fn walk_caps_cumulative_tree_bytes_on_dag_amplified_huge_tree() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(Vec::new());
    let huge_name = vec![b'a'; 64 * 1024 * 1024 - 64];
    let mut cur = store.add_tree(vec![RawEntry {
        name: huge_name,
        mode: 0o100_644,
        id: blob,
    }]);
    for _ in 0..15 {
        cur = store.add_tree(vec![
            RawEntry {
                name: b"a".to_vec(),
                mode: 0o040_000,
                id: cur,
            },
            RawEntry {
                name: b"b".to_vec(),
                mode: 0o040_000,
                id: cur,
            },
        ]);
    }
    store.reset_stats();

    let err = walk(&store, Some(&cur)).expect_err("tree DAG bomb must fail closed");
    assert_eq!(err, EngineError::MaxObjectBytesExceeded);
    let max_huge_reads = MAX_TOTAL_TREE_BYTES / (64 * 1024 * 1024 - 64);
    assert!(
        store.tree_reads() <= 15 + max_huge_reads + 2,
        "tree_size must stop reads before amplifying: {} reads",
        store.tree_reads()
    );
}

/// Accepted boundaries: the longest valid segment (`MAX_SEGMENT_BYTES`) and
/// the longest valid full path (`MAX_PATH_BYTES`) are not skipped, and one
/// byte past `MAX_PATH_BYTES` is.
#[test]
fn accepts_exact_segment_and_path_limit_boundaries() {
    let db = Db::embedded().expect("embedded db");
    let svk9003 = SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("svk");
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"ok\n".to_vec());

    // Exact MAX_SEGMENT_BYTES (255) as a root file name.
    let max_name = vec![b's'; MAX_SEGMENT_BYTES];
    let seg_root = store.add_tree(vec![RawEntry {
        name: max_name,
        mode: 0o100_644,
        id: blob,
    }]);
    let seg_walk = walk(&store, Some(&seg_root)).expect("walk");
    assert!(seg_walk.skipped.is_empty());
    assert_eq!(seg_walk.entries.len(), 1);
    assert_eq!(seg_walk.entries[0].path.as_bytes().len(), MAX_SEGMENT_BYTES);
    let seg_res = analyze_tree(&store, Some(&seg_root), db).expect("analyze");
    assert_eq!((seg_res.files_scanned, seg_res.files_skipped), (1, 0));
    assert!(!seg_res.findings.iter().any(|f| f.signal_id == svk9003));

    // Exact MAX_PATH_BYTES (4096): 17 segments of 240 bytes + 16 slashes.
    assert_eq!(17 * 240 + 16, MAX_PATH_BYTES);
    let mut cur = store.add_tree(vec![RawEntry {
        name: vec![b'f'; 240],
        mode: 0o100_644,
        id: blob,
    }]);
    for _ in 0..16 {
        cur = store.add_tree(vec![RawEntry {
            name: vec![b'd'; 240],
            mode: 0o040_000,
            id: cur,
        }]);
    }
    let path_walk = walk(&store, Some(&cur)).expect("walk");
    assert!(path_walk.skipped.is_empty());
    assert_eq!(path_walk.entries.len(), 1);
    assert_eq!(path_walk.entries[0].path.as_bytes().len(), MAX_PATH_BYTES);
    let path_res = analyze_tree(&store, Some(&cur), db).expect("analyze");
    assert_eq!((path_res.files_scanned, path_res.files_skipped), (1, 0));
    assert!(!path_res.findings.iter().any(|f| f.signal_id == svk9003));

    // One byte past MAX_PATH_BYTES is skipped as TooLong.
    let mut over = store.add_tree(vec![RawEntry {
        name: vec![b'f'; 241],
        mode: 0o100_644,
        id: blob,
    }]);
    for _ in 0..16 {
        over = store.add_tree(vec![RawEntry {
            name: vec![b'd'; 240],
            mode: 0o040_000,
            id: over,
        }]);
    }
    let over_walk = walk(&store, Some(&over)).expect("walk");
    assert_eq!(over_walk.skipped.len(), 1);
    assert_eq!(over_walk.skipped[0].reason, SkipReason::TooLong);
    assert!(over_walk.skipped[0].path.len() <= MAX_PATH_BYTES);
}
