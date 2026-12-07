//! Regression tests for ADR-0008 §2 DoS budgets and per-blob JSON memoization.

use synvak_core::analyzers::budget::{
    MAX_DUPLICATE_KEYS_PER_FILE, MAX_FINDINGS, MAX_TOTAL_PARSED_BYTES,
};
use synvak_core::analyzers::heuristics::MAX_TIER2_READ_BYTES;
use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_DUPLICATE_KEY, SVK_SENSITIVE_FILENAME, SVK_UNANALYZED_FILE,
};
use synvak_core::analyzers::tree::{MAX_CONFIG_BYTES, analyze_tree};
use synvak_core::git::{MemTreeStore, RawEntry};
use synvak_core::{Severity, SignalId};
use synvak_db::Db;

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
    let res = analyze_tree(&store, Some(&root), db).expect("analyze");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(res.findings.iter().any(|f| f.signal_id == svk9002));
    assert_eq!(
        store.blob_reads(),
        u64::try_from(full_count).expect("u64"),
        "BudgetExceeded blobs must never be inflated"
    );
    assert_eq!(store.blob_bytes_read(), MAX_TOTAL_PARSED_BYTES);
}

/// Audit #9a: `FilePresence` entries must check `blob_size()` without inflating blobs.
#[test]
fn file_presence_never_inflates_blobs() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let makefile_blob = store.add_blob(vec![b'#'; 512 * 1024]);
    let huge_build_rs = store.add_blob(vec![b'/'; 2 * 1024 * 1024]);

    let mut root_entries = Vec::with_capacity(101);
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
    root_entries.push(RawEntry {
        name: b"build.rs".to_vec(),
        mode: 0o100_644,
        id: huge_build_rs,
    });

    let root = store.add_tree(root_entries);
    let res = analyze_tree(&store, Some(&root), db).expect("analyze");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        res.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b"build.rs"),
        "oversized FilePresence entry must still fail closed with SVK9002"
    );
    assert_eq!(
        store.blob_reads(),
        0,
        "FilePresence must use blob_size() without inflating any blob"
    );
    assert_eq!(store.blob_bytes_read(), 0);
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
