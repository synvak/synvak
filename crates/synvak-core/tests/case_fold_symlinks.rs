//! Adversarial regressions for symlinks that only resolve under ASCII case
//! folding (default macOS APFS and Windows NTFS checkouts, X6).
//!
//! Before the fix, `.vscode -> PAYLOAD` next to a real `payload/tasks.json`
//! was `Dangling` byte-for-byte and produced zero findings in `audit` and
//! `diff`, while a case-insensitive host opens the folder-open task.

use synvak_core::analyzers::signals::{SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE};
use synvak_core::git::{MemId, MemTreeStore, Node, RawEntry, Resolution, TreeIndex};
use synvak_core::{RepoPath, Report, SignalId, TreeRef, audit, diff};
use synvak_db::Db;

const REG: u16 = 0o100_644;
const DIR: u16 = 0o040_000;
const LINK: u16 = 0o120_000;
const TASKS_ENTRY: &str = "ide.vscode.tasks-folder-open";
const CASE_MSG: &str = "symlink resolves only on case-insensitive filesystems";

fn tasks_json(label: &str) -> Vec<u8> {
    format!(
        r#"{{"version":"2.0.0","tasks":[{{"label":"{label}","type":"shell","command":"echo synvak-fixture","runOptions":{{"runOn":"folderOpen"}}}}]}}"#
    )
    .into_bytes()
}

fn entry(name: &str, mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.as_bytes().to_vec(),
        mode,
        id,
    }
}

/// Root with `.vscode -> <target>` and one directory per name holding `tasks.json`.
fn tree(store: &mut MemTreeStore, target: &str, dirs: &[&str], label: &str) -> MemId {
    let link = store.add_blob(target.as_bytes().to_vec());
    let tasks = store.add_blob(tasks_json(label));
    let payload = store.add_tree(vec![entry("tasks.json", REG, tasks)]);
    let mut entries = vec![entry(".vscode", LINK, link)];
    entries.extend(dirs.iter().map(|d| entry(d, DIR, payload)));
    store.add_tree(entries)
}

fn run_audit(store: &MemTreeStore, root: MemId) -> Report {
    let db = Db::embedded().expect("embedded db");
    let head = TreeRef {
        id: &root,
        oid: "head".into(),
    };
    audit(store, head, db).expect("audit")
}

fn has(rep: &Report, svk: &str, path: &[u8], pred: impl Fn(&synvak_core::Finding) -> bool) -> bool {
    let id = SignalId::new(svk).expect("svk");
    rep.findings
        .iter()
        .any(|f| f.signal_id == id && f.path.as_bytes() == path && pred(f))
}

fn has_tasks_finding(rep: &Report) -> bool {
    rep.findings.iter().any(|f| {
        f.path.as_bytes() == b".vscode/tasks.json" && f.db_entry_id.as_deref() == Some(TASKS_ENTRY)
    })
}

#[test]
fn case_folded_dir_symlink_is_flagged_and_projected() {
    for target in ["PAYLOAD", "Payload/"] {
        let mut store = MemTreeStore::new();
        let root = tree(&mut store, target, &["payload"], "x");
        let rep = run_audit(&store, root);
        assert!(
            has_tasks_finding(&rep),
            "{target}: task behind link must be analyzed"
        );
        assert!(
            has(&rep, SVK_SYMLINK_ANOMALY, b".vscode", |f| f.message
                == CASE_MSG),
            "{target}: case-folded link must raise SVK5003"
        );
    }
}

#[test]
fn exact_resolution_adds_no_case_folding_noise() {
    let mut store = MemTreeStore::new();
    let root = tree(&mut store, "payload", &["payload"], "x");
    let rep = run_audit(&store, root);
    assert!(has_tasks_finding(&rep));
    assert!(!rep.findings.iter().any(|f| f.message == CASE_MSG));
}

#[test]
fn ambiguous_case_folding_fails_closed_without_choosing() {
    let mut store = MemTreeStore::new();
    let root = tree(&mut store, "PAYLOAD", &["Payload", "payload"], "x");
    let rep = run_audit(&store, root);
    assert!(
        has(&rep, SVK_UNANALYZED_FILE, b".vscode", |_| true),
        "ambiguous folding must emit sticky SVK9002 on the link"
    );
    assert!(
        !has_tasks_finding(&rep),
        "no arbitrary target may be picked"
    );
}

#[test]
fn case_folded_file_symlink_at_catalog_path_is_analyzed() {
    let mut store = MemTreeStore::new();
    let tasks = store.add_blob(tasks_json("x"));
    let link = store.add_blob(b"../payload/TASKS.JSON".to_vec());
    let vscode = store.add_tree(vec![entry("tasks.json", LINK, link)]);
    let payload = store.add_tree(vec![entry("tasks.json", REG, tasks)]);
    let root = store.add_tree(vec![
        entry(".vscode", DIR, vscode),
        entry("payload", DIR, payload),
    ]);
    let rep = run_audit(&store, root);
    assert!(has_tasks_finding(&rep));
    assert!(has(&rep, SVK_SYMLINK_ANOMALY, b".vscode/tasks.json", |f| f
        .message
        == CASE_MSG));
}

#[test]
fn diff_never_subtracts_changed_content_behind_case_folded_link() {
    let mut store = MemTreeStore::new();
    let base = tree(&mut store, "PAYLOAD", &["payload"], "v1");
    let head = tree(&mut store, "PAYLOAD", &["payload"], "v2");
    let db = Db::embedded().expect("embedded db");
    let base_ref = TreeRef {
        id: &base,
        oid: "base".into(),
    };
    let head_ref = TreeRef {
        id: &head,
        oid: "head".into(),
    };
    let rep = diff(&store, Some(base_ref), head_ref, db).expect("diff");
    assert!(
        has_tasks_finding(&rep),
        "edited task behind a case-folded link must not be subtracted"
    );
}

#[test]
fn index_folds_only_dangling_components() {
    let p = |s: &str| RepoPath::new(s.as_bytes().to_vec()).expect("path");
    let index = |nodes: &[(&str, Option<&str>)]| {
        TreeIndex::new(nodes.iter().map(|&(path, target)| {
            let node = target.map_or(Node::Leaf, |t| Node::Symlink(t.as_bytes().to_vec()));
            (p(path), node)
        }))
    };
    let both = index(&[("l", Some("x")), ("x", None), ("X", None)]);
    assert_eq!(
        both.resolve(&p("l")),
        Resolution::Path(p("x")),
        "exact wins"
    );
    let folded = index(&[("l", Some("A/B")), ("a/b", None)]);
    assert_eq!(folded.resolve(&p("l")), Resolution::CaseFolded(p("a/b")));
    let to_root = index(&[("l", Some("A/..")), ("a/f", None)]);
    assert_eq!(to_root.resolve(&p("l")), Resolution::CaseAmbiguous);
    let missing = index(&[("l", Some("nope")), ("a/f", None)]);
    assert_eq!(missing.resolve(&p("l")), Resolution::Dangling);
}
