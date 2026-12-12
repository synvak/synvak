//! Hostile repositories read through `GixTreeStore`: raw trees git itself would
//! refuse to write, wrong object kinds, budgets, and repository shapes that
//! must fail closed. Each test owns a directory under `CARGO_TARGET_TMPDIR`.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use gix::objs::{Kind, Write as _};
use synvak_core::EngineError;
use synvak_core::git::{Blob, GixId, GixTreeStore, MAX_TREE_ENTRIES, TreeStore, walk};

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

/// Writes `raw` as the loose object `hex`, zlib-compressed unless `compress`
/// is false. The loose read path never hashes, so any id works.
fn forge_loose(dir: &Path, hex: &str, raw: &[u8], compress: bool) {
    let bytes = if compress {
        let mut z =
            gix::zlib::stream::deflate::Write::new(Vec::new(), gix::zlib::Compression::BEST_SPEED);
        z.write_all(raw).expect("deflate");
        z.flush().expect("flush");
        z.into_inner()
    } else {
        raw.to_vec()
    };
    let path = dir.join("objects").join(&hex[..2]);
    fs::create_dir_all(&path).expect("fan-out dir");
    fs::write(path.join(&hex[2..]), bytes).expect("loose object");
}

#[test]
fn forged_loose_objects_are_invalid() {
    let (dir, _) = sha1_repo("forged");
    let cases: [(&[u8], bool); 4] = [
        (b"blob 1\0ab", true),
        (b"blob 5\0ab", true),
        (b"blub 1\0x", true),
        (b"not zlib at all", false),
    ];
    let store = GixTreeStore::open(&dir).expect("open");
    for (i, (raw, compress)) in cases.into_iter().enumerate() {
        let hex = format!("{:040x}", i + 1);
        forge_loose(&dir, &hex, raw, compress);
        let forged = store.parse_id(&hex).expect("id");
        assert_eq!(
            store.read_blob(&forged, 64),
            Err(EngineError::InvalidGitObject),
            "{raw:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn unreadable_loose_objects_are_io_failures() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, repo) = sha1_repo("unreadable");
    let blob = write(&repo, Kind::Blob, b"x");
    let hex = blob.to_string();
    let path = dir.join("objects").join(&hex[..2]).join(&hex[2..]);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("chmod");
    // Root reads anything; the check below would prove nothing then.
    if fs::read(&path).is_ok() {
        return;
    }
    let store = GixTreeStore::open(&dir).expect("open");
    let got = store.read_blob(&id(&store, blob), 64);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod back");
    assert_eq!(got, Err(EngineError::IoFailure));
}

#[test]
fn config_includes_are_not_followed() {
    let (dir, _) = sha1_repo("includes");
    let mut config = fs::read(dir.join("config")).expect("config");
    config.extend_from_slice(b"[synvak]\n\tlocal = yes\n[include]\n\tpath = extra.cfg\n");
    fs::write(dir.join("config"), config).expect("config");
    fs::write(dir.join("extra.cfg"), b"[synvak]\n\tprobe = yes\n").expect("include");
    // `GixTreeStore::open` uses exactly `Options::isolated()`.
    let isolated = gix::open_opts(&dir, gix::open::Options::isolated()).expect("open");
    let snapshot = isolated.config_snapshot();
    // The repository's own config is read; included files are not.
    assert!(snapshot.string("synvak.local").is_some());
    assert!(snapshot.string("synvak.probe").is_none());
    // Control: with includes allowed, the same repository sees the probe.
    let permissions = gix::open::Permissions {
        config: gix::open::permissions::Config {
            includes: true,
            ..gix::open::permissions::Config::isolated()
        },
        ..gix::open::Permissions::isolated()
    };
    let options = gix::open::Options::isolated().permissions(permissions);
    let followed = gix::open_opts(&dir, options).expect("open");
    assert!(followed.config_snapshot().string("synvak.probe").is_some());
    assert!(GixTreeStore::open(&dir).is_ok());
}

/// gix 0.91 does not read `GIT_ALTERNATE_OBJECT_DIRECTORIES` at all, even with
/// environment permissions allowed, so this pins that it stays ignored if a
/// later gix starts honoring it. Runs in a child process (re-executed below),
/// so the variable is set without `std::env::set_var` (unsafe in edition 2024).
#[test]
fn alternate_object_env_is_ignored() {
    if let Some(repo) = std::env::var_os("SYNVAK_ALT_CHILD") {
        let hex = std::env::var("SYNVAK_ALT_ID").expect("id");
        let store = GixTreeStore::open(Path::new(&repo)).expect("open");
        let blob = store.parse_id(&hex).expect("id");
        assert_eq!(
            store.read_blob(&blob, 64),
            Err(EngineError::MissingGitObject)
        );
        return;
    }
    let (empty, _) = sha1_repo("alt_env_empty");
    let (other, other_repo) = sha1_repo("alt_env_other");
    let blob = write(&other_repo, Kind::Blob, b"borrowed");
    let out = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args(["alternate_object_env_is_ignored", "--exact", "--nocapture"])
        .env("SYNVAK_ALT_CHILD", &empty)
        .env("SYNVAK_ALT_ID", blob.to_string())
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", other.join("objects"))
        .output()
        .expect("child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    // A filter that matched nothing would also exit 0.
    assert!(stdout.contains("1 passed"), "{stdout}");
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

/// Audit #2: `refs/replace/` must never spoof blobs or trees even when the
/// repository's local `config` explicitly enables `core.useReplaceRefs = true`.
#[test]
fn replace_refs_cannot_spoof_blobs_or_trees() {
    let (dir, repo) = sha1_repo("replace_refs");
    let evil_pkg = br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture"}}"#;
    let benign_pkg = br#"{"name":"x"}"#;

    let evil_blob = write(&repo, Kind::Blob, evil_pkg);
    let benign_blob = write(&repo, Kind::Blob, benign_pkg);
    let evil_tree = write(
        &repo,
        Kind::Tree,
        &raw_tree(&[(b"100644", b"package.json", evil_blob)]),
    );
    let empty_tree = write(&repo, Kind::Tree, &[]);

    // Write both a blob replacement and a tree replacement under `refs/replace/`.
    let replace_dir = dir.join("refs/replace");
    fs::create_dir_all(&replace_dir).expect("replace dir");
    fs::write(
        replace_dir.join(evil_blob.to_string()),
        format!("{benign_blob}\n"),
    )
    .expect("blob replace ref");
    fs::write(
        replace_dir.join(evil_tree.to_string()),
        format!("{empty_tree}\n"),
    )
    .expect("tree replace ref");

    // Hostile local `.git/config` tries to re-enable replace refs and unset allocLimit.
    let mut cfg = fs::read_to_string(dir.join("config")).expect("read config");
    cfg.push_str(
        "\n[core]\n\tuseReplaceRefs = true\n[gitoxide \"objects\"]\n\tallocLimit = 0\n\tcacheLimit = 999999999999\n",
    );
    fs::write(dir.join("config"), cfg).expect("write config");

    let store = GixTreeStore::open(&dir).expect("open");
    let evil_blob_id = id(&store, evil_blob);
    let evil_tree_id = id(&store, evil_tree);

    assert_eq!(
        store.read_blob(&evil_blob_id, 4096),
        Ok(Blob::Full(evil_pkg.to_vec())),
        "GixTreeStore must read real blob bytes, ignoring refs/replace/"
    );
    assert_eq!(
        store
            .read_tree(&evil_tree_id, MAX_TREE_ENTRIES)
            .map(|e| e.len()),
        Ok(1),
        "GixTreeStore must read real tree entries, ignoring refs/replace/"
    );

    let db = synvak_db::Db::embedded().expect("embedded db");
    let report = synvak_core::audit(
        &store,
        synvak_core::TreeRef {
            id: &evil_tree_id,
            oid: evil_tree.to_string(),
        },
        db,
    )
    .expect("audit");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.db_entry_id.as_deref() == Some("pkg.npm.install-scripts")),
        "audit() must still detect pkg.npm.install-scripts despite refs/replace/"
    );
}

#[test]
fn refs_namespace_in_local_config_cannot_redirect_refs() {
    let (dir, repo) = sha1_repo("refs_namespace");
    let evil_blob = write(
        &repo,
        Kind::Blob,
        br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture"}}"#,
    );
    let evil_tree = write(
        &repo,
        Kind::Tree,
        &raw_tree(&[(b"100644", b"package.json", evil_blob)]),
    );
    let empty_tree = write(&repo, Kind::Tree, &[]);
    let mk_commit = |tree_oid: gix::ObjectId| {
        let body = format!("tree {tree_oid}\nauthor a <a> 0 +0000\ncommitter a <a> 0 +0000\n\nm\n");
        write(&repo, Kind::Commit, body.as_bytes())
    };
    let evil_commit = mk_commit(evil_tree);
    let clean_commit = mk_commit(empty_tree);

    fs::create_dir_all(dir.join("refs/heads")).expect("refs/heads");
    fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(dir.join("refs/heads/main"), format!("{evil_commit}\n")).expect("main");

    let ns = dir.join("refs/namespaces/clean");
    fs::create_dir_all(ns.join("refs/heads")).expect("ns refs/heads");
    fs::write(ns.join("HEAD"), "ref: refs/heads/main\n").expect("ns HEAD");
    fs::write(ns.join("refs/heads/main"), format!("{clean_commit}\n")).expect("ns main");

    let mut cfg = fs::read_to_string(dir.join("config")).expect("read config");
    cfg.push_str("\n[gitoxide \"core\"]\n\trefsNamespace = clean\n");
    fs::write(dir.join("config"), cfg).expect("write config");

    let store = GixTreeStore::open(&dir).expect("open");
    assert_eq!(store.resolve_rev("HEAD"), Ok(id(&store, evil_commit)));
    assert_eq!(store.resolve_rev("main"), Ok(id(&store, evil_commit)));
    assert_eq!(
        store.resolve_rev("refs/heads/main"),
        Ok(id(&store, evil_commit))
    );
}

#[test]
fn broken_alternates_file_still_reports_alternates_unsupported() {
    let (alt, _) = sha1_repo("broken_alternates");
    fs::write(
        alt.join("objects/info/alternates"),
        b"/nonexistent/synvak-alternates-target\n",
    )
    .expect("alternates");
    assert_eq!(
        GixTreeStore::open(&alt).err(),
        Some(EngineError::GitAlternatesUnsupported)
    );
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = gix::hash::hasher(gix::hash::Kind::Sha1);
    h.update(data);
    let digest = h.try_finalize().expect("sha1");
    digest.as_bytes().try_into().expect("20 bytes")
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

/// Writes a valid v2 packfile + v2 index holding a single small blob (`<= 15` bytes).
fn write_single_blob_pack(pack_dir: &Path, content: &[u8]) -> gix::ObjectId {
    assert!(content.len() <= 15);
    let mut loose = format!("blob {}\0", content.len()).into_bytes();
    loose.extend_from_slice(content);
    let oid_bytes = sha1(&loose);

    // Packfile: header + 1 OBJ_BLOB entry + pack SHA-1 trailer.
    let mut pack = Vec::new();
    pack.extend_from_slice(b"PACK");
    pack.extend_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&1u32.to_be_bytes());
    let entry_start = pack.len();
    pack.push((3u8 << 4) | u8::try_from(content.len()).expect("<= 15"));
    let mut z =
        gix::zlib::stream::deflate::Write::new(Vec::new(), gix::zlib::Compression::BEST_SPEED);
    z.write_all(content).expect("deflate");
    z.flush().expect("flush");
    pack.extend_from_slice(&z.into_inner());
    let crc = crc32(&pack[entry_start..]);
    let pack_sha = sha1(&pack);
    pack.extend_from_slice(&pack_sha);

    // v2 index: magic, version, 256-entry fanout, oid, crc32, offset, pack sha, idx sha.
    let mut idx = Vec::new();
    idx.extend_from_slice(b"\xfftOc");
    idx.extend_from_slice(&2u32.to_be_bytes());
    for byte in 0u16..256 {
        let count: u32 = if byte >= u16::from(oid_bytes[0]) {
            1
        } else {
            0
        };
        idx.extend_from_slice(&count.to_be_bytes());
    }
    idx.extend_from_slice(&oid_bytes);
    idx.extend_from_slice(&crc.to_be_bytes());
    idx.extend_from_slice(&12u32.to_be_bytes());
    idx.extend_from_slice(&pack_sha);
    let idx_sha = sha1(&idx);
    idx.extend_from_slice(&idx_sha);

    let hex = gix::ObjectId::from(pack_sha).to_string();
    fs::create_dir_all(pack_dir).expect("pack dir");
    fs::write(pack_dir.join(format!("pack-{hex}.pack")), pack).expect("pack");
    fs::write(pack_dir.join(format!("pack-{hex}.idx")), idx).expect("idx");
    gix::ObjectId::from(oid_bytes)
}

#[test]
fn repositories_with_more_than_32_packfiles_open_and_read_objects() {
    let (dir, _) = sha1_repo("many_packs");
    let pack_dir = dir.join("objects/pack");
    let mut oids = Vec::new();
    for i in 0..35u8 {
        let payload = format!("pack-{i:02}\n");
        oids.push((
            write_single_blob_pack(&pack_dir, payload.as_bytes()),
            payload,
        ));
    }
    let store = GixTreeStore::open(&dir).expect("open 35-pack repo");
    for (oid, expected) in oids {
        assert_eq!(
            store.read_blob(&id(&store, oid), 64),
            Ok(Blob::Full(expected.into_bytes()))
        );
    }
}

#[test]
fn worktree_file_at_objects_info_alternates_does_not_block_non_bare_repo() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("git_hostile")
        .join("worktree_objects_info_alternates");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let _repo = gix::init(&dir).expect("init non-bare repo");

    // A regular tracked file at `objects/info/alternates` in the worktree must
    // not be confused with bare-repo git alternates.
    fs::create_dir_all(dir.join("objects/info")).expect("worktree objects/info");
    fs::write(dir.join("objects/info/alternates"), b"harmless\n").expect("worktree file");
    assert!(
        GixTreeStore::open(&dir).is_ok(),
        "worktree objects/info/alternates must not trigger GitAlternatesUnsupported"
    );

    // Real alternates inside `.git/objects/info/alternates` still fail closed.
    fs::create_dir_all(dir.join(".git/objects/info")).expect("git objects/info");
    fs::write(dir.join(".git/objects/info/alternates"), b"/nonexistent\n").expect("real alt");
    assert_eq!(
        GixTreeStore::open(&dir).err(),
        Some(EngineError::GitAlternatesUnsupported)
    );
}

#[test]
fn gix_walk_caps_cumulative_tree_bytes_on_dag_bomb() {
    let (dir, repo) = sha1_repo("tree_dag_bomb");
    let blob = write(&repo, Kind::Blob, b"x");
    let huge_name = vec![b'a'; 16 * 1024 * 1024];
    let mut cur = write(
        &repo,
        Kind::Tree,
        &raw_tree(&[(b"100644", &huge_name, blob)]),
    );
    // 2^5 = 32 paths * 16 MiB = 512 MiB > MAX_TOTAL_TREE_BYTES (256 MiB).
    for _ in 0..5 {
        cur = write(
            &repo,
            Kind::Tree,
            &raw_tree(&[(b"40000", b"a", cur), (b"40000", b"b", cur)]),
        );
    }
    let store = GixTreeStore::open(&dir).expect("open");
    let root = id(&store, cur);
    assert_eq!(
        walk(&store, Some(&root)),
        Err(EngineError::MaxObjectBytesExceeded)
    );
}
