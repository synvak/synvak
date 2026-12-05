//! Hostile repositories read through `GixTreeStore`: raw trees git itself would
//! refuse to write, wrong object kinds, budgets, and repository shapes that
//! must fail closed. Each test owns a directory under `CARGO_TARGET_TMPDIR`.

use std::fs;
use std::path::PathBuf;

use gix::objs::{Kind, Write as _};
use synvak_core::EngineError;
use synvak_core::git::{Blob, GixId, GixTreeStore, MAX_TREE_ENTRIES, TreeStore};

/// Creates an empty bare repository, ignoring the developer's git config.
fn repo(name: &str, hash: gix::hash::Kind) -> (PathBuf, gix::Repository) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("git_hostile")
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean");
    }
    let create = gix::create::Options {
        object_hash: Some(hash),
        ..Default::default()
    };
    let repo = gix::ThreadSafeRepository::init_opts(
        &dir,
        gix::create::Kind::Bare,
        create,
        gix::open::Options::isolated(),
    )
    .expect("init")
    .to_thread_local();
    (dir, repo)
}

fn sha1_repo(name: &str) -> (PathBuf, gix::Repository) {
    repo(name, gix::hash::Kind::Sha1)
}

fn write(repo: &gix::Repository, kind: Kind, data: &[u8]) -> gix::ObjectId {
    repo.objects.write_buf(kind, data).expect("write")
}

/// A raw tree body; `git mktree` would reject most of these.
fn raw_tree(entries: &[(&[u8], &[u8], gix::ObjectId)]) -> Vec<u8> {
    let mut buf = Vec::new();
    for (mode, name, id) in entries {
        buf.extend_from_slice(mode);
        buf.push(b' ');
        buf.extend_from_slice(name);
        buf.push(0);
        buf.extend_from_slice(id.as_bytes());
    }
    buf
}

fn id(store: &GixTreeStore, oid: gix::ObjectId) -> GixId {
    store.parse_id(&oid.to_string()).expect("id")
}

#[test]
fn wrong_kinds_and_missing_objects_are_typed_errors() {
    let (dir, repo) = sha1_repo("kinds");
    let blob = write(&repo, Kind::Blob, b"x");
    let tree = write(&repo, Kind::Tree, &raw_tree(&[(b"100644", b"a", blob)]));
    let store = GixTreeStore::open(&dir).expect("open");
    let (blob, tree) = (id(&store, blob), id(&store, tree));
    let missing = store.parse_id(&"1".repeat(40)).expect("id");
    assert_eq!(
        store.read_tree(&blob, MAX_TREE_ENTRIES),
        Err(EngineError::InvalidGitObject)
    );
    assert_eq!(
        store.read_blob(&tree, 64),
        Err(EngineError::InvalidGitObject)
    );
    assert_eq!(
        store.resolve_tree(&blob),
        Err(EngineError::InvalidGitObject)
    );
    assert_eq!(
        store.read_tree(&missing, MAX_TREE_ENTRIES),
        Err(EngineError::MissingGitObject)
    );
    assert_eq!(
        store.read_blob(&missing, 64),
        Err(EngineError::MissingGitObject)
    );
    assert_eq!(
        store.parse_id(&"1".repeat(64)),
        Err(EngineError::InvalidGitObject)
    );
    assert_eq!(
        store.parse_id("not-hex"),
        Err(EngineError::InvalidGitObject)
    );
}

#[test]
fn trees_over_the_entry_budget_fail_closed() {
    let (dir, repo) = sha1_repo("tree_budget");
    let blob = write(&repo, Kind::Blob, b"x");
    let tree = write(
        &repo,
        Kind::Tree,
        &raw_tree(&[(b"100644", b"a", blob), (b"100644", b"b", blob)]),
    );
    let store = GixTreeStore::open(&dir).expect("open");
    let tree = id(&store, tree);
    assert_eq!(
        store.read_tree(&tree, 1),
        Err(EngineError::MaxTreeEntriesExceeded)
    );
    assert_eq!(store.read_tree(&tree, 2).map(|v| v.len()), Ok(2));
}

#[test]
fn blobs_over_budget_are_sized_not_read() {
    let (dir, repo) = sha1_repo("blob_budget");
    let big = write(&repo, Kind::Blob, &vec![b'a'; 1 << 20]);
    let store = GixTreeStore::open(&dir).expect("open");
    let big = id(&store, big);
    assert_eq!(
        store.read_blob(&big, 1024),
        Ok(Blob::TooLarge { size: 1 << 20 })
    );
    assert_eq!(
        store.read_blob(&big, 1 << 20),
        Ok(Blob::Full(vec![b'a'; 1 << 20]))
    );
}

#[test]
fn commits_resolve_to_their_tree() {
    let (dir, repo) = sha1_repo("commits");
    let blob = write(&repo, Kind::Blob, b"x");
    let tree = write(&repo, Kind::Tree, &raw_tree(&[(b"100644", b"a", blob)]));
    let body = format!("tree {tree}\nauthor a <a> 0 +0000\ncommitter a <a> 0 +0000\n\nmsg\n");
    let commit = write(&repo, Kind::Commit, body.as_bytes());
    let bad = write(&repo, Kind::Commit, b"parent 1111\ntree x\n");
    let store = GixTreeStore::open(&dir).expect("open");
    assert_eq!(
        store.resolve_tree(&id(&store, commit)),
        Ok(id(&store, tree))
    );
    assert_eq!(
        store.resolve_tree(&id(&store, bad)),
        Err(EngineError::InvalidGitObject)
    );
    // The empty tree is never written by `git init`, but git and gix both know it.
    let empty = store
        .parse_id("4b825dc642cb6eb9a060e54bf8d69288fbee4904")
        .expect("id");
    assert_eq!(store.resolve_tree(&empty), Ok(empty));
    assert_eq!(store.read_tree(&empty, MAX_TREE_ENTRIES), Ok(Vec::new()));
}

#[test]
fn unsupported_repositories_fail_closed() {
    let (sha256, _) = repo("sha256", gix::hash::Kind::Sha256);
    assert_eq!(
        GixTreeStore::open(&sha256).err(),
        Some(EngineError::Sha256RepoUnsupported)
    );

    let (alt, _) = sha1_repo("alternates");
    let (other, _) = sha1_repo("alternates_target");
    fs::write(
        alt.join("objects/info/alternates"),
        other.join("objects").as_os_str().as_encoded_bytes(),
    )
    .expect("alternates");
    assert_eq!(
        GixTreeStore::open(&alt).err(),
        Some(EngineError::GitAlternatesUnsupported)
    );

    let not_repo = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("git_hostile")
        .join("not_a_repo");
    fs::create_dir_all(&not_repo).expect("dir");
    assert_eq!(
        GixTreeStore::open(&not_repo).err(),
        Some(EngineError::IoFailure)
    );
}
