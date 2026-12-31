//! Symlink resolution at its limits: too-deep directories and hop counts.

use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE,
};
use synvak_core::analyzers::snapshot::MAX_PROJECTED_SYMLINK_BYTES;
use synvak_core::analyzers::tree::{MAX_PROJECTED_SYMLINK_PATHS, analyze_tree};
use synvak_core::git::{
    MAX_NESTING_DEPTH, MAX_PATH_BYTES, MAX_RESOLVE_STEPS, MAX_SEGMENT_BYTES, MAX_SYMLINK_HOPS,
    MAX_TARGET_BYTES, MAX_TOTAL_SYMLINK_TARGET_BYTES, MemId, MemTreeStore, Node, RawEntry,
    Resolution, SkipReason, TreeIndex, walk,
};
use synvak_core::{RepoPath, Severity, SignalId, TreeRef, audit, diff};
use synvak_db::Db;

fn entry(name: &[u8], mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode,
        id,
    }
}

fn p(path: &str) -> RepoPath {
    RepoPath::new(path.as_bytes().to_vec()).expect("valid path")
}

/// `d` repeated `levels` times, joined by `/`.
fn deep(levels: usize) -> String {
    vec!["d"; levels].join("/")
}

#[test]
fn links_into_too_deep_directories_are_unanalyzed() {
    let mut s = MemTreeStore::new();
    let file = s.add_blob(Vec::new());
    let mut dir = s.add_tree(vec![entry(b"f", 0o100_644, file)]);
    for _ in 1..MAX_NESTING_DEPTH {
        dir = s.add_tree(vec![entry(b"d", 0o040_000, dir)]);
    }
    let too_deep = deep(MAX_NESTING_DEPTH);
    let parent = deep(MAX_NESTING_DEPTH - 1);
    let links = [
        (b"to_deep".as_slice(), too_deep.clone()),
        (b"to_deep_up", format!("{too_deep}/..")),
        (b"to_parent", parent.clone()),
        (b"to_missing", format!("{parent}/missing")),
    ];
    let mut root = vec![entry(b"d", 0o040_000, dir)];
    for (name, target) in &links {
        root.push(entry(
            name,
            0o120_000,
            s.add_blob(target.clone().into_bytes()),
        ));
    }
    let root = s.add_tree(root);
    let tree = walk(&s, Some(&root)).expect("walk");
    let skipped: Vec<(&[u8], SkipReason)> = tree
        .skipped
        .iter()
        .map(|k| (k.path.as_slice(), k.reason))
        .collect();
    assert_eq!(skipped, vec![(too_deep.as_bytes(), SkipReason::TooDeep)]);

    let index = TreeIndex::from_walk(&s, &tree).expect("index");
    assert_eq!(index.resolve(&p("to_deep")), Resolution::Unanalyzed);
    assert_eq!(index.resolve(&p("to_deep_up")), Resolution::Unanalyzed);
    // Only skipped entries live below this directory, but a checkout has it.
    assert_eq!(index.resolve(&p("to_parent")), Resolution::Path(p(&parent)));
    assert_eq!(index.resolve(&p("to_missing")), Resolution::Dangling);
}

/// Link names of the chain `l0 -> ... -> l{links-1} -> big`: `links` links
/// followed before `big` (oversized) is reached.
fn chain(links: usize) -> Vec<(String, String)> {
    (0..links)
        .map(|i| {
            let next = if i + 1 == links {
                "big".to_owned()
            } else {
                format!("l{}", i + 1)
            };
            (format!("l{i}"), next)
        })
        .collect()
}

#[test]
fn oversized_target_counts_as_a_hop_via_new() {
    let resolve = |links: usize| {
        let mut nodes: Vec<(RepoPath, Node)> = chain(links)
            .into_iter()
            .map(|(name, target)| (p(&name), Node::Symlink(target.into_bytes())))
            .collect();
        nodes.push((p("big"), Node::OversizedSymlink));
        TreeIndex::new(nodes).resolve(&p("l0"))
    };
    assert_eq!(resolve(MAX_SYMLINK_HOPS - 1), Resolution::InvalidTarget);
    assert_eq!(resolve(MAX_SYMLINK_HOPS), Resolution::TooManyHops);
}

#[test]
fn oversized_target_counts_as_a_hop_via_from_walk() {
    let resolve = |links: usize| {
        let mut s = MemTreeStore::new();
        let mut root: Vec<RawEntry<MemId>> = chain(links)
            .into_iter()
            .map(|(name, target)| {
                let id = s.add_blob(target.into_bytes());
                entry(name.as_bytes(), 0o120_000, id)
            })
            .collect();
        let big = s.add_blob(vec![b'a'; MAX_TARGET_BYTES + 1]);
        root.push(entry(b"big", 0o120_000, big));
        let root = s.add_tree(root);
        let tree = walk(&s, Some(&root)).expect("walk");
        TreeIndex::from_walk(&s, &tree)
            .expect("index")
            .resolve(&p("l0"))
    };
    assert_eq!(resolve(MAX_SYMLINK_HOPS - 1), Resolution::InvalidTarget);
    assert_eq!(resolve(MAX_SYMLINK_HOPS), Resolution::TooManyHops);
}

#[test]
fn directory_symlink_projection_enforces_budget_and_emits_svk9002() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();
    let payload = s.add_blob(b"ok\n".to_vec());

    // 2,000 files in `d/` × 30 directory symlinks to `d` = 60,000 > MAX_PROJECTED_SYMLINK_PATHS.
    let files_per_dir = 2_000usize;
    let symlink_count = (MAX_PROJECTED_SYMLINK_PATHS / files_per_dir) + 5;

    let dir_entries: Vec<RawEntry<MemId>> = (0..files_per_dir)
        .map(|i| entry(format!("f{i:04}.txt").as_bytes(), 0o100_644, payload))
        .collect();
    let dir_id = s.add_tree(dir_entries);
    let target_blob = s.add_blob(b"d".to_vec());

    let mut root_entries = Vec::with_capacity(symlink_count + 1);
    root_entries.push(entry(b"d", 0o040_000, dir_id));
    for i in 0..symlink_count {
        root_entries.push(entry(
            format!("link_{i:03}").as_bytes(),
            0o120_000,
            target_blob,
        ));
    }
    let root = s.add_tree(root_entries);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        res.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.severity == Severity::High),
        "exceeding MAX_PROJECTED_SYMLINK_PATHS must fail closed with SVK9002 High"
    );
}

/// Audit #3: nested directory symlinks (`.devcontainer -> stage`,
/// `stage/app -> ../payload`, `payload/devcontainer.json`) must be projected
/// recursively so catalog configs behind multi-hop dir symlinks are detected.
#[test]
fn nested_directory_symlinks_project_catalog_configs() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();

    let cfg = s.add_blob(br#"{"name":"x","postCreateCommand":"echo synvak-fixture"}"#.to_vec());
    let payload_dir = s.add_tree(vec![entry(b"devcontainer.json", 0o100_644, cfg)]);
    let app_target = s.add_blob(b"../payload".to_vec());
    let stage_dir = s.add_tree(vec![entry(b"app", 0o120_000, app_target)]);
    let dc_target = s.add_blob(b"stage".to_vec());

    let root = s.add_tree(vec![
        entry(b".devcontainer", 0o120_000, dc_target),
        entry(b"stage", 0o040_000, stage_dir),
        entry(b"payload", 0o040_000, payload_dir),
    ]);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk1001
                && f.path.as_bytes() == b".devcontainer/app/devcontainer.json"
                && f.db_entry_id.as_deref() == Some("ide.devcontainer.lifecycle-hooks")
        }),
        "expected nested directory symlink projection to detect .devcontainer/app/devcontainer.json, got {:?}",
        res.findings
    );
}

/// Audit #3: a recursive directory symlink cycle (`a -> b`, `b/sub -> ../a`)
/// must terminate deterministically and fail closed with `SVK9002`.
#[test]
fn nested_directory_symlink_cycle_fails_closed_with_svk9002() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();

    let to_a = s.add_blob(b"../a".to_vec());
    let b_dir = s.add_tree(vec![entry(b"sub", 0o120_000, to_a)]);
    let to_b = s.add_blob(b"b".to_vec());
    let root = s.add_tree(vec![
        entry(b"a", 0o120_000, to_b),
        entry(b"b", 0o040_000, b_dir),
    ]);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        res.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.severity == Severity::High),
        "directory symlink cycle must fail closed with High SVK9002, got {:?}",
        res.findings
    );
}

/// Audit #14: a symlink at a catalog path pointing to `.` (`Resolution::Root`)
/// must emit `SVK5003` as a non-file target rather than projecting the whole repo.
#[test]
fn root_symlink_at_catalog_path_emits_svk5003() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();

    let dot = s.add_blob(b".".to_vec());
    let root = s.add_tree(vec![entry(b"package.json", 0o120_000, dot)]);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk5003 = SignalId::new(SVK_SYMLINK_ANOMALY).expect("valid");
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk5003
                && f.severity == Severity::High
                && f.path.as_bytes() == b"package.json"
        }),
        "package.json -> . must emit High SVK5003, got {:?}",
        res.findings
    );
}

/// G-01: once [`MAX_TOTAL_SYMLINK_TARGET_BYTES`] is spent, a valid link is
/// "unknown" (`Unanalyzed`), never `InvalidTarget`, so `diff` cannot treat the
/// unchanged `.vscode -> payload` link as equal while `payload/` gains a config.
#[test]
fn exhausted_total_target_budget_is_unanalyzed_and_sticky_in_diff() {
    let mut s = MemTreeStore::new();
    let pads = MAX_TOTAL_SYMLINK_TARGET_BYTES / MAX_TARGET_BYTES;
    // `!` sorts before `.`, so the padding spends the budget before `.vscode`.
    let mut root: Vec<RawEntry<MemId>> = (0..pads)
        .map(|i| {
            let mut target = format!("pad{i:05}/").into_bytes();
            target.resize(MAX_TARGET_BYTES, b'x');
            entry(
                format!("!pad_{i:05}").as_bytes(),
                0o120_000,
                s.add_blob(target),
            )
        })
        .collect();
    root.push(entry(
        b".vscode",
        0o120_000,
        s.add_blob(b"payload".to_vec()),
    ));
    let keep = s.add_blob(b"keep\n".to_vec());
    let tasks = s.add_blob(
        br#"{"tasks": [{"command": "echo synvak-fixture", "runOptions": {"runOn": "folderOpen"}}]}"#
            .to_vec(),
    );
    let base_payload = s.add_tree(vec![entry(b"keep.txt", 0o100_644, keep)]);
    let head_payload = s.add_tree(vec![
        entry(b"keep.txt", 0o100_644, keep),
        entry(b"tasks.json", 0o100_644, tasks),
    ]);
    let mut base_entries = root.clone();
    base_entries.push(entry(b"payload", 0o040_000, base_payload));
    root.push(entry(b"payload", 0o040_000, head_payload));
    let base = s.add_tree(base_entries);
    let head = s.add_tree(root);

    let index = TreeIndex::from_walk(&s, &walk(&s, Some(&head)).expect("walk")).expect("index");
    assert_eq!(index.resolve(&p(".vscode")), Resolution::Unanalyzed);

    let base_ref = TreeRef {
        id: &base,
        oid: "base".into(),
    };
    let head_ref = TreeRef {
        id: &head,
        oid: "head".into(),
    };
    let rep = diff(&s, Some(base_ref), head_ref, Db::embedded().expect("db")).expect("diff");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b".vscode"),
        "budget-cut link must stay fail-closed in diff: {:?}",
        rep.findings
    );
}

/// Builds a G-06 segment-amplification tree: a 15-hop chain where each link
/// packs ~2,000 `./` segments, plus enough `!sNNNN` links (sorting before `.`)
/// to spend `MAX_RESOLVE_STEPS` before `.vscode` and `.envrc` are resolved.
fn build_g06_tree(s: &mut MemTreeStore, payload_dir: MemId) -> MemId {
    let pad = "./".repeat(2000);
    let mut root = Vec::new();
    for i in 0..15 {
        let next = if i + 1 == 15 {
            format!("{pad}missing_leaf")
        } else {
            format!("{pad}l{}", i + 1)
        };
        assert!(next.len() <= MAX_TARGET_BYTES);
        root.push(entry(
            format!("l{i}").as_bytes(),
            0o120_000,
            s.add_blob(next.into_bytes()),
        ));
    }
    // Each `!sNNNN` link crosses 16 hops (~32k segs) x 2 passes (~64k segs),
    // so `leaves` easily exceeds `MAX_RESOLVE_STEPS` while staying fast.
    let leaves = (MAX_RESOLVE_STEPS / 60_000) + 4;
    let entry_target = s.add_blob(format!("{pad}l0").into_bytes());
    for i in 0..leaves {
        root.push(entry(
            format!("!s{i:04}").as_bytes(),
            0o120_000,
            entry_target,
        ));
    }
    root.push(entry(
        b".vscode",
        0o120_000,
        s.add_blob(b"payload".to_vec()),
    ));
    root.push(entry(
        b".envrc",
        0o120_000,
        s.add_blob(b"payload/run.sh".to_vec()),
    ));
    root.push(entry(b"payload", 0o040_000, payload_dir));
    s.add_tree(root)
}

/// G-06: once `MAX_RESOLVE_STEPS` is spent on a tree, subsequent resolutions
/// return `Resolution::Unanalyzed` and emit sticky `SVK9002` that `diff` never
/// subtracts, even when the links themselves did not change between base and head.
#[test]
fn g06_resolver_segment_budget_fails_closed_and_is_sticky_in_diff() {
    let db = Db::embedded().expect("db");
    let mut s = MemTreeStore::new();
    let keep = s.add_blob(b"keep\n".to_vec());
    let tasks = s.add_blob(
        br#"{"tasks":[{"command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#
            .to_vec(),
    );
    let script = s.add_blob(b"echo synvak-fixture\n".to_vec());
    let base_payload = s.add_tree(vec![entry(b"keep.txt", 0o100_644, keep)]);
    let head_payload = s.add_tree(vec![
        entry(b"keep.txt", 0o100_644, keep),
        entry(b"tasks.json", 0o100_644, tasks),
        entry(b"run.sh", 0o100_644, script),
    ]);
    let base = build_g06_tree(&mut s, base_payload);
    let head = build_g06_tree(&mut s, head_payload);

    let head_ref = TreeRef {
        id: &head,
        oid: "head".into(),
    };
    let audited = audit(&s, head_ref.clone(), db).expect("audit");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        audited
            .findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b".vscode"),
        "expected SVK9002 on .vscode after spending resolver budget: {:?}",
        audited.findings
    );
    assert!(
        audited
            .findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b".envrc"),
        "expected SVK9002 on direct catalog symlink .envrc: {:?}",
        audited.findings
    );

    let diffed = diff(
        &s,
        Some(TreeRef {
            id: &base,
            oid: "base".into(),
        }),
        head_ref,
        db,
    )
    .expect("diff");
    assert!(
        diffed
            .findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b".vscode"),
        "diff must never subtract SVK9002 on .vscode: {:?}",
        diffed.findings
    );
    assert!(
        diffed
            .findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b".envrc"),
        "diff must never subtract SVK9002 on .envrc: {:?}",
        diffed.findings
    );
}

const ENVRC_ENTRY: &str = "shell.direnv.envrc";
const ENVRC_PAYLOAD: &[u8] = b"export FOO=bar\n";

/// Builds the physical catalog tree for a virtual path whose suffix after the
/// 400-byte link path is exactly `rest_len` bytes.
fn catalog_tree_for_rest_len(
    s: &mut MemTreeStore,
    payload: MemId,
    rest_len: usize,
) -> (MemId, Vec<u8>) {
    let tail = b".envrc";
    let mut segments: Vec<Vec<u8>> = Vec::new();
    let mut remaining = rest_len;
    while remaining > tail.len() {
        let len = (remaining - tail.len() - 1).min(250);
        assert!((1..=MAX_SEGMENT_BYTES).contains(&len));
        segments.push(vec![b'p'; len]);
        remaining -= len + 1;
    }
    assert_eq!(remaining, tail.len());

    let mut rest = Vec::with_capacity(rest_len);
    for segment in &segments {
        rest.extend_from_slice(segment);
        rest.push(b'/');
    }
    rest.extend_from_slice(tail);
    assert_eq!(rest.len(), rest_len);

    let mut cur = s.add_tree(vec![entry(b".envrc", 0o100_644, payload)]);
    for segment in segments.iter().rev() {
        cur = s.add_tree(vec![entry(segment, 0o040_000, cur)]);
    }
    (cur, rest)
}

fn long_virtual_path_parts(
    s: &mut MemTreeStore,
    payload: MemId,
    rest_len: usize,
) -> (MemId, String, MemId, Vec<u8>, Vec<u8>) {
    let link_parent = "l".repeat(200);
    let link_name = "l".repeat(199);
    assert!(link_parent.len() <= MAX_SEGMENT_BYTES);
    assert!(link_name.len() <= MAX_SEGMENT_BYTES);
    let (target_contents, rest) = catalog_tree_for_rest_len(s, payload, rest_len);
    let target_blob = s.add_blob(b"../d".to_vec());
    let link_parent_tree = s.add_tree(vec![entry(link_name.as_bytes(), 0o120_000, target_blob)]);
    let link_path = format!("{link_parent}/{link_name}").into_bytes();
    assert_eq!(link_path.len(), 400);
    (
        target_contents,
        link_parent,
        link_parent_tree,
        link_path,
        rest,
    )
}

fn long_virtual_path_tree(
    s: &mut MemTreeStore,
    payload: MemId,
    rest_len: usize,
) -> (MemId, Vec<u8>, Vec<u8>) {
    let (target_contents, link_parent, link_parent_tree, link_path, rest) =
        long_virtual_path_parts(s, payload, rest_len);
    let root = s.add_tree(vec![
        entry(b"d", 0o040_000, target_contents),
        entry(link_parent.as_bytes(), 0o040_000, link_parent_tree),
    ]);
    (root, link_path, rest)
}

#[test]
fn projected_virtual_path_accepts_exact_max_path_bytes() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();
    let envrc = s.add_blob(ENVRC_PAYLOAD.to_vec());
    let rest_len = MAX_PATH_BYTES - 400 - 1;
    let (root, link_path, rest) = long_virtual_path_tree(&mut s, envrc, rest_len);
    let mut virtual_path = link_path.clone();
    virtual_path.push(b'/');
    virtual_path.extend_from_slice(&rest);
    assert_eq!(virtual_path.len(), MAX_PATH_BYTES);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk1001
                && f.path.as_bytes() == virtual_path.as_slice()
                && f.db_entry_id.as_deref() == Some(ENVRC_ENTRY)
        }),
        "catalog config at exact MAX_PATH_BYTES virtual path must be analyzed"
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == link_path.as_slice()),
        "exact MAX_PATH_BYTES virtual path must not exhaust projection budget"
    );
}

#[test]
fn projected_virtual_path_rejects_max_path_bytes_plus_one_with_svk9002() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();
    let envrc = s.add_blob(ENVRC_PAYLOAD.to_vec());
    let rest_len = MAX_PATH_BYTES - 400;
    let (root, link_path, rest) = long_virtual_path_tree(&mut s, envrc, rest_len);
    let mut virtual_path = link_path.clone();
    virtual_path.push(b'/');
    virtual_path.extend_from_slice(&rest);
    assert_eq!(virtual_path.len(), MAX_PATH_BYTES + 1);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk9002
                && f.severity == Severity::High
                && f.path.as_bytes() == link_path.as_slice()
        }),
        "virtual path one byte over MAX_PATH_BYTES must fail closed on the link"
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.signal_id == svk1001 && f.path.as_bytes() == virtual_path.as_slice()),
        "oversized virtual path must not be projected as an analyzed catalog path"
    );
}

#[test]
fn projected_path_count_accepts_exact_max_projected_symlink_paths() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();
    let dummy = s.add_blob(b"ok\n".to_vec());
    let envrc = s.add_blob(ENVRC_PAYLOAD.to_vec());

    // `!` sorts before `.`, so the catalog file is the 50,000th projected entry.
    let mut target_entries = Vec::with_capacity(MAX_PROJECTED_SYMLINK_PATHS);
    for i in 0..(MAX_PROJECTED_SYMLINK_PATHS - 1) {
        target_entries.push(entry(format!("!f{i:05}.txt").as_bytes(), 0o100_644, dummy));
    }
    target_entries.push(entry(b".envrc", 0o100_644, envrc));
    let target = s.add_tree(target_entries);
    let link_target = s.add_blob(b"d".to_vec());
    let root = s.add_tree(vec![
        entry(b"d", 0o040_000, target),
        entry(b"link", 0o120_000, link_target),
    ]);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk1001
                && f.path.as_bytes() == b"link/.envrc"
                && f.db_entry_id.as_deref() == Some(ENVRC_ENTRY)
        }),
        "the 50,000th projected entry must still be analyzed"
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b"link"),
        "exactly MAX_PROJECTED_SYMLINK_PATHS must be accepted"
    );
}

fn padded_segments(rest_len: usize, tail_len: usize) -> Vec<Vec<u8>> {
    let mut segments = Vec::new();
    let mut remaining = rest_len;
    while remaining > tail_len {
        let len = (remaining - tail_len - 1).min(250);
        assert!((1..=MAX_SEGMENT_BYTES).contains(&len));
        segments.push(vec![b'p'; len]);
        remaining -= len + 1;
    }
    assert_eq!(remaining, tail_len);
    segments
}

/// Builds `MAX_PROJECTED_SYMLINK_PATHS` projected entries whose virtual paths
/// sum to exactly `MAX_PROJECTED_SYMLINK_BYTES + extra_bytes`, with the
/// catalog `.envrc` sorted last.
fn projected_byte_limit_tree(
    s: &mut MemTreeStore,
    payload: MemId,
    dummy: MemId,
    extra_bytes: usize,
) -> (MemId, Vec<u8>, Vec<u8>) {
    let entries = MAX_PROJECTED_SYMLINK_PATHS;
    let total = MAX_PROJECTED_SYMLINK_BYTES + extra_bytes;
    let link_len = 400usize;
    let tail = b".envrc";
    // Average filename is ~10 bytes; leaves prefix length 259 for this budget.
    let base = total / entries - 10;
    let prefix_len = base - link_len - 2;
    let segments = padded_segments(prefix_len + 1 + tail.len(), tail.len());
    let joined_prefix_len = segments.iter().map(Vec::len).sum::<usize>() + segments.len() - 1;
    assert_eq!(joined_prefix_len, prefix_len);

    let filename_sum = total - entries * base;
    let dummy_sum = filename_sum - tail.len();
    let base_name_len = dummy_sum / (entries - 1);
    let long_count = dummy_sum % (entries - 1);
    let short_count = entries - 1 - long_count;
    assert!((2..MAX_SEGMENT_BYTES).contains(&base_name_len));
    assert!(base + base_name_len < MAX_PATH_BYTES);

    let mut deepest = Vec::with_capacity(entries);
    for i in 0..short_count {
        let name = format!("!{i:0width$}", width = base_name_len - 1);
        assert_eq!(name.len(), base_name_len);
        deepest.push(entry(name.as_bytes(), 0o100_644, dummy));
    }
    for i in 0..long_count {
        let name = format!("!{i:0width$}", width = base_name_len);
        assert_eq!(name.len(), base_name_len + 1);
        deepest.push(entry(name.as_bytes(), 0o100_644, dummy));
    }
    deepest.push(entry(tail, 0o100_644, payload));
    let mut cur = s.add_tree(deepest);
    for segment in segments.iter().rev() {
        cur = s.add_tree(vec![entry(segment, 0o040_000, cur)]);
    }

    let link_parent = "l".repeat(200);
    let link_name = "l".repeat(199);
    let target_blob = s.add_blob(b"../d".to_vec());
    let link_parent_tree = s.add_tree(vec![entry(link_name.as_bytes(), 0o120_000, target_blob)]);
    let root = s.add_tree(vec![
        entry(b"d", 0o040_000, cur),
        entry(link_parent.as_bytes(), 0o040_000, link_parent_tree),
    ]);
    let link_path = format!("{link_parent}/{link_name}").into_bytes();
    assert_eq!(link_path.len(), link_len);
    let mut last_virtual = link_path.clone();
    last_virtual.push(b'/');
    for segment in &segments {
        last_virtual.extend_from_slice(segment);
        last_virtual.push(b'/');
    }
    last_virtual.extend_from_slice(tail);
    assert_eq!(last_virtual.len(), base + tail.len());
    (root, link_path, last_virtual)
}

#[test]
fn projected_bytes_accept_exact_count_and_byte_limits_together() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();
    let dummy = s.add_blob(b"ok\n".to_vec());
    let envrc = s.add_blob(ENVRC_PAYLOAD.to_vec());
    let (root, link_path, last_virtual) = projected_byte_limit_tree(&mut s, envrc, dummy, 0);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk1001
                && f.path.as_bytes() == last_virtual.as_slice()
                && f.db_entry_id.as_deref() == Some(ENVRC_ENTRY)
        }),
        "the last projected entry at exact byte and count limits must be analyzed"
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == link_path.as_slice()),
        "exactly MAX_PROJECTED_SYMLINK_BYTES across MAX_PROJECTED_SYMLINK_PATHS must be accepted"
    );
}

#[test]
fn projected_bytes_reject_one_byte_over_limit_with_svk9002() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();
    let dummy = s.add_blob(b"ok\n".to_vec());
    let envrc = s.add_blob(ENVRC_PAYLOAD.to_vec());
    let (root, link_path, last_virtual) = projected_byte_limit_tree(&mut s, envrc, dummy, 1);

    let res = analyze_tree(&s, Some(&root), db).expect("analyze_tree");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == svk9002
                && f.severity == Severity::High
                && f.path.as_bytes() == link_path.as_slice()
        }),
        "one byte over MAX_PROJECTED_SYMLINK_BYTES must fail closed on the link"
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.signal_id == svk1001 && f.path.as_bytes() == last_virtual.as_slice()),
        "the over-budget projected catalog path must not be analyzed"
    );
}

#[test]
fn diff_never_subtracts_oversized_projected_path_sentinel() {
    let db = Db::embedded().expect("embedded db");
    let mut s = MemTreeStore::new();
    let envrc = s.add_blob(ENVRC_PAYLOAD.to_vec());
    let readme_v1 = s.add_blob(b"v1\n".to_vec());
    let readme_v2 = s.add_blob(b"v2\n".to_vec());
    let rest_len = MAX_PATH_BYTES - 400;
    let (target, link_parent, link_parent_tree, link_path, rest) =
        long_virtual_path_parts(&mut s, envrc, rest_len);
    let base = s.add_tree(vec![
        entry(b"d", 0o040_000, target),
        entry(link_parent.as_bytes(), 0o040_000, link_parent_tree),
        entry(b"README.md", 0o100_644, readme_v1),
    ]);
    let head = s.add_tree(vec![
        entry(b"d", 0o040_000, target),
        entry(link_parent.as_bytes(), 0o040_000, link_parent_tree),
        entry(b"README.md", 0o100_644, readme_v2),
    ]);
    let rep = diff(
        &s,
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
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    assert!(
        rep.findings.iter().any(|f| {
            f.signal_id == svk9002
                && f.severity == Severity::High
                && f.path.as_bytes() == link_path.as_slice()
        }),
        "oversized projected path SVK9002 must never be subtracted in diff"
    );
    let mut virtual_path = link_path.clone();
    virtual_path.push(b'/');
    virtual_path.extend_from_slice(&rest);
    assert_eq!(virtual_path.len(), MAX_PATH_BYTES + 1);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.signal_id == svk1001 && f.path.as_bytes() == virtual_path.as_slice()),
        "oversized virtual path must not become a finding in diff"
    );
}
