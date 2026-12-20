//! Revision resolution through `GixTreeStore::resolve_rev`: full ids, exact
//! reference names, annotated tags, and hostile reference files. Refs are
//! written as raw files so each test controls exactly what is on disk.

use std::fs;
use std::path::{Path, PathBuf};

use gix::objs::{Kind, Write as _};
use synvak_core::EngineError;
use synvak_core::git::{GixTreeStore, MAX_TAG_PEELS};

const SIG: &str = "A <a@example.invalid> 0 +0000";

/// An empty bare repository plus one commit; returns (dir, repo, tree, commit).
fn repo(name: &str) -> (PathBuf, gix::Repository, gix::ObjectId, gix::ObjectId) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("git_refs")
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean");
    }
    let repo = gix::ThreadSafeRepository::init_opts(
        &dir,
        gix::create::Kind::Bare,
        gix::create::Options::default(),
        gix::open::Options::isolated(),
    )
    .expect("init")
    .to_thread_local();
    let tree = repo.objects.write_buf(Kind::Tree, b"").expect("tree");
    let body = format!("tree {tree}\nauthor {SIG}\ncommitter {SIG}\n\nc\n");
    let commit = repo
        .objects
        .write_buf(Kind::Commit, body.as_bytes())
        .expect("commit");
    (dir, repo, tree, commit)
}

fn tag(repo: &gix::Repository, target: gix::ObjectId, kind: &str) -> gix::ObjectId {
    let body = format!("object {target}\ntype {kind}\ntag t\ntagger {SIG}\n\nt\n");
    repo.objects
        .write_buf(Kind::Tag, body.as_bytes())
        .expect("tag")
}

fn write_ref(dir: &Path, name: &str, content: &str) {
    let path = dir.join(name);
    fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    fs::write(path, content).expect("ref");
}

fn resolve(store: &GixTreeStore, rev: &str) -> Result<String, EngineError> {
    store.resolve_rev(rev).map(|id| id.to_string())
}

#[test]
fn full_ids_and_branches_resolve_to_their_tree() {
    let (dir, _repo, tree, commit) = repo("branches");
    write_ref(&dir, "refs/heads/main", &format!("{commit}\n"));
    write_ref(&dir, "HEAD", "ref: refs/heads/main\n");
    let store = GixTreeStore::open(&dir).expect("open");
    for rev in ["HEAD", "main", "heads/main", "refs/heads/main"] {
        assert_eq!(resolve(&store, rev), Ok(commit.to_string()), "{rev}");
    }
    let id = store.resolve_rev(&commit.to_string()).expect("full id");
    assert_eq!(
        store.resolve_tree(&id).map(|t| t.to_string()),
        Ok(tree.to_string())
    );
}

#[test]
fn packed_refs_resolve_and_tags_win_over_branches_like_git() {
    let (dir, repo, _tree, commit) = repo("packed");
    let other = repo
        .objects
        .write_buf(Kind::Blob, b"not the tag")
        .expect("blob");
    let packed = format!(
        "# pack-refs with: peeled fully-peeled sorted \n{other} refs/heads/v1\n{commit} refs/tags/v1\n"
    );
    write_ref(&dir, "packed-refs", &packed);
    let store = GixTreeStore::open(&dir).expect("open");
    assert_eq!(resolve(&store, "v1"), Ok(commit.to_string()));
    assert_eq!(resolve(&store, "heads/v1"), Ok(other.to_string()));
}

#[test]
fn annotated_tags_peel_to_the_tree_within_the_limit() {
    let (dir, repo, tree, commit) = repo("tags");
    let mut target = tag(&repo, commit, "commit");
    for _ in 1..MAX_TAG_PEELS {
        target = tag(&repo, target, "tag");
    }
    write_ref(&dir, "refs/tags/deep", &format!("{target}\n"));
    let too_deep = tag(&repo, target, "tag");
    write_ref(&dir, "refs/tags/too-deep", &format!("{too_deep}\n"));
    let store = GixTreeStore::open(&dir).expect("open");

    let deep = store.resolve_rev("deep").expect("deep");
    assert_eq!(
        deep.to_string(),
        target.to_string(),
        "resolve_rev never peels"
    );
    assert_eq!(
        store.resolve_tree(&deep).map(|t| t.to_string()),
        Ok(tree.to_string())
    );
    let too_deep = store.resolve_rev("too-deep").expect("too deep");
    assert_eq!(
        store.resolve_tree(&too_deep),
        Err(EngineError::InvalidGitObject)
    );
}

#[test]
fn unknown_and_rev_parse_syntax_are_unknown_revisions() {
    let (dir, _repo, _tree, commit) = repo("unknown");
    write_ref(&dir, "refs/heads/main", &format!("{commit}\n"));
    let store = GixTreeStore::open(&dir).expect("open");
    let short = &commit.to_string()[..12];
    for rev in [
        "",
        "nope",
        "main~1",
        "main^",
        "a..b",
        "@{u}",
        short,
        "refs/heads/",
    ] {
        assert_eq!(
            resolve(&store, rev),
            Err(EngineError::UnknownRevision),
            "{rev:?}"
        );
    }
}

#[test]
fn unborn_head_is_an_unknown_revision() {
    let (dir, _repo, _tree, _commit) = repo("unborn");
    write_ref(&dir, "HEAD", "ref: refs/heads/main\n");
    let store = GixTreeStore::open(&dir).expect("open");
    assert_eq!(resolve(&store, "HEAD"), Err(EngineError::UnknownRevision));
}

#[test]
fn hostile_reference_files_fail_closed() {
    let (dir, _repo, _tree, _commit) = repo("hostile");
    write_ref(&dir, "refs/heads/a", "ref: refs/heads/b\n");
    write_ref(&dir, "refs/heads/b", "ref: refs/heads/a\n");
    write_ref(&dir, "refs/heads/junk", "not a ref\n");
    let store = GixTreeStore::open(&dir).expect("open");
    assert_eq!(resolve(&store, "a"), Err(EngineError::InvalidGitObject));
    assert_eq!(resolve(&store, "junk"), Err(EngineError::InvalidGitObject));
}

#[test]
fn resolve_tree_and_time_extracts_utc_committer_time_only() {
    let (dir, repo, _tree, _commit) = repo("commit-time");
    let tree = repo.objects.write_buf(Kind::Tree, b"").expect("tree");
    let body = format!(
        "tree {tree}\n\
author A <a@example.invalid> 111 -0500\n\
committer B <b@example.invalid> 1780272000 +0900\n\n\
committer C <c@example.invalid> 999999999 +0000\n"
    );
    let commit = repo
        .objects
        .write_buf(Kind::Commit, body.as_bytes())
        .expect("commit");
    let annotated = tag(&repo, commit, "commit");
    let store = GixTreeStore::open(&dir).expect("open");

    let commit_id = store.resolve_rev(&commit.to_string()).expect("commit id");
    assert_eq!(
        store
            .resolve_tree_and_time(&commit_id)
            .map(|(t, time)| (t.to_string(), time)),
        Ok((tree.to_string(), Some(1_780_272_000)))
    );

    let tag_id = store.resolve_rev(&annotated.to_string()).expect("tag id");
    assert_eq!(
        store
            .resolve_tree_and_time(&tag_id)
            .map(|(t, time)| (t.to_string(), time)),
        Ok((tree.to_string(), Some(1_780_272_000)))
    );

    let tree_id = store.resolve_rev(&tree.to_string()).expect("tree id");
    assert_eq!(
        store
            .resolve_tree_and_time(&tree_id)
            .map(|(t, time)| (t.to_string(), time)),
        Ok((tree.to_string(), None))
    );
}

#[test]
fn resolve_tree_and_time_ignores_spoofed_committer_line_in_body() {
    let (dir, repo, _tree, _commit) = repo("commit-time-spoof");
    let tree = repo.objects.write_buf(Kind::Tree, b"").expect("tree");
    let body = format!(
        "tree {tree}\n\
author A <a@example.invalid> 0 +0000\n\n\
committer Spoof <s@example.invalid> 1780272000 +0000\n"
    );
    let commit = repo
        .objects
        .write_buf(Kind::Commit, body.as_bytes())
        .expect("commit");
    let store = GixTreeStore::open(&dir).expect("open");
    let commit_id = store.resolve_rev(&commit.to_string()).expect("commit id");

    assert_eq!(
        store
            .resolve_tree_and_time(&commit_id)
            .map(|(t, time)| (t.to_string(), time)),
        Ok((tree.to_string(), None))
    );
}
