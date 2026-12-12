//! Adversarial regressions for catalog directories backed by gitlinks
//! (submodules), whose checked-out contents synvak never walks.
//!
//! Before the fix, `.vscode` as a gitlink (or `.vscode -> sub` with `sub` a
//! gitlink) produced zero findings, although a recursive submodule checkout
//! fills it with another repository's autorun configs.

use synvak_core::analyzers::signals::{SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_TREE_ENTRY};
use synvak_core::git::{MemId, MemTreeStore, RawEntry, Resolution, TreeIndex, walk};
use synvak_core::{RepoPath, Report, SignalId, TreeRef, audit, diff};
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

/// `.vscode -> l1 -> ... -> sub/inner`, following `hops` links in total.
fn chain_into_gitlink(store: &mut MemTreeStore, hops: usize) -> MemId {
    let names: Vec<String> = (1..hops).map(|i| format!("l{i}")).collect();
    let mut links: Vec<(&str, &str)> = Vec::new();
    let mut from = ".vscode";
    for name in &names {
        links.push((from, name));
        from = name;
    }
    links.push((from, "sub/inner"));
    tree(store, &["sub"], &links)
}

#[test]
fn multi_hop_symlink_chain_into_gitlink_fails_closed() {
    // Before the fix, only the 1-hop chain was caught: entering `sub/inner`
    // resolved as `Dangling`, so 2+ hops produced zero findings (G-02).
    for hops in [1, 2, synvak_core::git::MAX_SYMLINK_HOPS] {
        let mut store = MemTreeStore::new();
        let root = chain_into_gitlink(&mut store, hops);
        let rep = run_audit(&store, root);
        assert!(has_svk9003(&rep, b".vscode"), "{hops} hops: {rep:?}");
    }
}

#[test]
fn multi_hop_chain_into_gitlink_stays_sticky_in_diff() {
    let mut store = MemTreeStore::new();
    let base = chain_into_gitlink(&mut store, 2);
    let readme = store.add_blob(b"v2\n".to_vec());
    let mut head_entries = vec![entry("README.md", REG, readme)];
    let commit = store.add_blob(b"submodule-commit".to_vec());
    head_entries.push(entry("sub", GITLINK, commit));
    for (name, target) in [(".vscode", "l1"), ("l1", "sub/inner")] {
        head_entries.push(entry(
            name,
            LINK,
            store.add_blob(target.as_bytes().to_vec()),
        ));
    }
    let head = store.add_tree(head_entries);
    let base_ref = TreeRef {
        id: &base,
        oid: "base".into(),
    };
    let head_ref = TreeRef {
        id: &head,
        oid: "head".into(),
    };
    let db = Db::embedded().expect("db");
    let rep = diff(&store, Some(base_ref), head_ref, db).expect("diff");
    assert!(has_svk9003(&rep, b".vscode"), "{rep:?}");
}

#[test]
fn projected_catalog_file_into_gitlink_fails_closed() {
    // `.vscode -> stage` is a real directory; its `tasks.json` links into `sub`.
    let mut store = MemTreeStore::new();
    let inner = store.add_blob(b"../sub/inner/tasks.json".to_vec());
    let stage = store.add_tree(vec![entry("tasks.json", LINK, inner)]);
    let commit = store.add_blob(b"submodule-commit".to_vec());
    let dir_link = store.add_blob(b"stage".to_vec());
    let root = store.add_tree(vec![
        entry(".vscode", LINK, dir_link),
        entry("stage", DIR, stage),
        entry("sub", GITLINK, commit),
    ]);
    let rep = run_audit(&store, root);
    assert!(has_svk9003(&rep, b".vscode/tasks.json"), "{rep:?}");
}

#[test]
fn non_catalog_links_into_submodules_stay_silent() {
    let mut store = MemTreeStore::new();
    let root = tree(
        &mut store,
        &["third_party"],
        &[("include", "third_party/include"), ("docs", "include/docs")],
    );
    let rep = run_audit(&store, root);
    assert!(rep.findings.is_empty(), "{:?}", rep.findings);
}

#[test]
fn gitlink_inside_projected_catalog_directory_fails_closed() {
    // Physical `.devcontainer/app` as a gitlink is caught; the same layout
    // reached through `.devcontainer -> stage` must be too (gitlink at
    // `stage/app`, or `stage/app` linking to or into gitlink `sub`).
    for app in [None, Some("../sub"), Some("../sub/nested")] {
        let mut store = MemTreeStore::new();
        let commit = store.add_blob(b"submodule-commit".to_vec());
        let app_entry = match app {
            None => entry("app", GITLINK, commit),
            Some(t) => entry("app", LINK, store.add_blob(t.as_bytes().to_vec())),
        };
        let stage = store.add_tree(vec![app_entry]);
        let dir_link = store.add_blob(b"stage".to_vec());
        let root = store.add_tree(vec![
            entry(".devcontainer", LINK, dir_link),
            entry("stage", DIR, stage),
            entry("sub", GITLINK, commit),
        ]);
        let rep = run_audit(&store, root);
        assert!(has_svk9003(&rep, b".devcontainer/app"), "{app:?}: {rep:?}");
    }
}

#[test]
fn symlink_escaping_through_gitlink_dot_dot_emits_svk5003_while_child_dot_dot_stays_gitlink() {
    let mut store = MemTreeStore::new();
    let root = tree(
        &mut store,
        &["sub"],
        &[
            ("escape", "sub/../../etc/passwd"),
            ("git_escape", "sub/../.git/hooks/post-checkout"),
            ("to_root", "sub/./.."),
            ("child_dotdot", "sub/x/.."),
        ],
    );
    let w = walk(&store, Some(&root)).expect("walk");
    let idx = TreeIndex::from_walk(&store, &w).expect("index");
    let p = |s: &str| RepoPath::new(s.as_bytes().to_vec()).expect("path");
    assert_eq!(idx.resolve(&p("escape")), Resolution::Outside);
    assert_eq!(idx.resolve(&p("git_escape")), Resolution::Outside);
    assert_eq!(idx.resolve(&p("to_root")), Resolution::Root);
    // `sub/x/..` enters `x` inside the submodule, which could be a symlink.
    assert_eq!(idx.resolve(&p("child_dotdot")), Resolution::EntersGitlink);

    let rep = run_audit(&store, root);
    let svk5003 = SignalId::new(SVK_SYMLINK_ANOMALY).expect("svk");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id == svk5003 && f.path.as_bytes() == b"escape"),
        "sub/../../etc/passwd must emit SVK5003: {:?}",
        rep.findings
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id == svk5003 && f.path.as_bytes() == b"git_escape"),
        "sub/../.git/... must emit SVK5003: {:?}",
        rep.findings
    );
}
