//! Adversarial regressions for catalog directories backed by gitlinks
//! (submodules), whose checked-out contents synvak never walks.
//!
//! Before the fix, `.vscode` as a gitlink (or `.vscode -> sub` with `sub` a
//! gitlink) produced zero findings, although a recursive submodule checkout
//! fills it with another repository's autorun configs.

use synvak_core::analyzers::signals::SVK_UNANALYZED_TREE_ENTRY;
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{Report, SignalId, TreeRef, audit, diff};
use synvak_db::Db;

const REG: u16 = 0o100_644;
const LINK: u16 = 0o120_000;
const GITLINK: u16 = 0o160_000;
const DIR: u16 = 0o040_000;

fn entry(name: &str, mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.as_bytes().to_vec(),
        mode,
        id,
    }
}

fn run_audit(store: &MemTreeStore, root: MemId) -> Report {
    let head = TreeRef {
        id: &root,
        oid: "head".into(),
    };
    audit(store, head, Db::embedded().expect("db")).expect("audit")
}

fn has_svk9003(rep: &Report, path: &[u8]) -> bool {
    let id = SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("svk");
    rep.findings
        .iter()
        .any(|f| f.signal_id == id && f.path.as_bytes() == path)
}

/// Root holding a gitlink at each of `gitlinks` and `name -> target` links.
fn tree(store: &mut MemTreeStore, gitlinks: &[&str], links: &[(&str, &str)]) -> MemId {
    // A gitlink id names a commit in another repository; it is never read.
    let commit = store.add_blob(b"submodule-commit".to_vec());
    let mut entries: Vec<_> = gitlinks.iter().map(|g| entry(g, GITLINK, commit)).collect();
    for (name, target) in links {
        let blob = store.add_blob(target.as_bytes().to_vec());
        entries.push(entry(name, LINK, blob));
    }
    store.add_tree(entries)
}

#[test]
fn gitlink_at_catalog_directory_fails_closed() {
    for dir in [".vscode", ".devcontainer", ".claude", ".VSCODE"] {
        let mut store = MemTreeStore::new();
        let root = tree(&mut store, &[dir], &[]);
        let rep = run_audit(&store, root);
        assert!(
            has_svk9003(&rep, dir.as_bytes()),
            "{dir} gitlink must raise SVK9003"
        );
    }
}

#[test]
fn nested_gitlink_under_catalog_wildcard_directory_fails_closed() {
    let mut store = MemTreeStore::new();
    let commit = store.add_blob(b"submodule-commit".to_vec());
    let devcontainer = store.add_tree(vec![entry("app", GITLINK, commit)]);
    let root = store.add_tree(vec![entry(".devcontainer", DIR, devcontainer)]);
    let rep = run_audit(&store, root);
    assert!(has_svk9003(&rep, b".devcontainer/app"));
}

#[test]
fn symlink_into_gitlink_at_catalog_directory_fails_closed() {
    for target in ["sub", "sub/inner", "./sub/inner/"] {
        let mut store = MemTreeStore::new();
        let root = tree(&mut store, &["sub"], &[(".vscode", target)]);
        let rep = run_audit(&store, root);
        assert!(
            has_svk9003(&rep, b".vscode"),
            "{target}: link into gitlink must raise SVK9003"
        );
    }
}

#[test]
fn ordinary_submodules_stay_silent() {
    let mut store = MemTreeStore::new();
    let commit = store.add_blob(b"submodule-commit".to_vec());
    let third_party = store.add_tree(vec![entry("foo", GITLINK, commit)]);
    let pkg = store.add_tree(vec![entry(".vscode", GITLINK, commit)]);
    let readme = store.add_blob(b"docs\n".to_vec());
    let link = store.add_blob(b"third_party/foo".to_vec());
    let root = store.add_tree(vec![
        entry("README.md", REG, readme),
        entry("pkg", DIR, pkg),
        entry("third_party", DIR, third_party),
        entry("vendor", LINK, link),
    ]);
    let rep = run_audit(&store, root);
    assert!(
        rep.findings.is_empty(),
        "non-catalog submodules must add no findings: {:?}",
        rep.findings
    );
}

#[test]
fn diff_never_subtracts_catalog_gitlink() {
    let mut store = MemTreeStore::new();
    let commit = store.add_blob(b"submodule-commit".to_vec());
    let r1 = store.add_blob(b"v1\n".to_vec());
    let r2 = store.add_blob(b"v2\n".to_vec());
    let base = store.add_tree(vec![
        entry(".vscode", GITLINK, commit),
        entry("README.md", REG, r1),
    ]);
    let head = store.add_tree(vec![
        entry(".vscode", GITLINK, commit),
        entry("README.md", REG, r2),
    ]);
    let base_ref = TreeRef {
        id: &base,
        oid: "base".into(),
    };
    let head_ref = TreeRef {
        id: &head,
        oid: "head".into(),
    };
    let rep = diff(
        &store,
        Some(base_ref),
        head_ref,
        Db::embedded().expect("db"),
    )
    .expect("diff");
    assert!(
        has_svk9003(&rep, b".vscode"),
        "SVK9003 must stay sticky in diff"
    );
}
