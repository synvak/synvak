//! End-to-end runs of the built binary against real bare repositories:
//! stdout carries only the document, stderr only diagnostics, and exit codes
//! follow ADR-0009 §4.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use gix::objs::{Kind, Write as _};

const SIG: &str = "A <a@example.invalid> 0 +0000";

struct Repo {
    dir: PathBuf,
    git_dir: PathBuf,
    repo: gix::Repository,
}

impl Repo {
    fn new(name: &str) -> Self {
        Self::init(name, gix::create::Kind::Bare)
    }

    fn new_worktree(name: &str) -> Self {
        Self::init(name, gix::create::Kind::WithWorktree)
    }

    fn init(name: &str, kind: gix::create::Kind) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_run")
            .join(name);
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clean");
        }
        let repo = gix::ThreadSafeRepository::init_opts(
            &dir,
            kind,
            gix::create::Options::default(),
            gix::open::Options::isolated(),
        )
        .expect("init")
        .to_thread_local();
        let git_dir = repo.git_dir().to_path_buf();
        Self { dir, git_dir, repo }
    }

    /// Writes a commit of a flat tree of regular files and points `branch` at it.
    fn commit(&self, branch: &str, files: &[(&str, &[u8])]) -> String {
        self.commit_at(branch, files, 0, "+0000")
    }

    fn commit_at(&self, branch: &str, files: &[(&str, &[u8])], unix_secs: i64, tz: &str) -> String {
        let tree = self.flat_tree(files);
        self.write_commit(branch, &tree, &[], unix_secs, tz)
    }

    fn commit_child(&self, branch: &str, files: &[(&str, &[u8])], parent: &str) -> String {
        let tree = self.flat_tree(files);
        self.write_commit(branch, &tree, &[parent], 0, "+0000")
    }

    fn commit_paths(&self, branch: &str, files: &[(&str, &[u8])]) -> String {
        let tree = self.nested_tree(files);
        self.write_commit(branch, &tree, &[], 0, "+0000")
    }

    fn nested_tree(&self, files: &[(&str, &[u8])]) -> gix::ObjectId {
        let mut dirs: std::collections::BTreeMap<&str, Vec<(&str, &[u8])>> =
            std::collections::BTreeMap::new();
        let mut leaves: Vec<(&str, &[u8])> = Vec::new();
        for &(path, body) in files {
            match path.split_once('/') {
                Some((dir, rest)) => dirs.entry(dir).or_default().push((rest, body)),
                None => leaves.push((path, body)),
            }
        }
        let mut entries: Vec<(String, bool, gix::ObjectId)> = Vec::new();
        for (name, body) in leaves {
            let blob = self.repo.objects.write_buf(Kind::Blob, body).expect("blob");
            entries.push((name.to_owned(), false, blob));
        }
        for (dir, sub) in dirs {
            entries.push((dir.to_owned(), true, self.nested_tree(&sub)));
        }
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut tree = Vec::new();
        for (name, is_dir, id) in entries {
            let mode = if is_dir { "40000" } else { "100644" };
            tree.extend_from_slice(format!("{mode} {name}\0").as_bytes());
            tree.extend_from_slice(id.as_bytes());
        }
        self.repo
            .objects
            .write_buf(Kind::Tree, &tree)
            .expect("tree")
    }

    fn flat_tree(&self, files: &[(&str, &[u8])]) -> gix::ObjectId {
        let mut files = files.to_vec();
        files.sort_by_key(|(name, _)| *name);
        let mut tree = Vec::new();
        for (name, body) in files {
            let blob = self.repo.objects.write_buf(Kind::Blob, body).expect("blob");
            tree.extend_from_slice(format!("100644 {name}\0").as_bytes());
            tree.extend_from_slice(blob.as_bytes());
        }
        self.repo
            .objects
            .write_buf(Kind::Tree, &tree)
            .expect("tree")
    }

    fn write_commit(
        &self,
        branch: &str,
        tree: &gix::ObjectId,
        parents: &[&str],
        unix_secs: i64,
        tz: &str,
    ) -> String {
        let sig = format!("A <a@example.invalid> {unix_secs} {tz}");
        let mut body = format!("tree {tree}\n");
        for parent in parents {
            body.push_str(&format!("parent {parent}\n"));
        }
        body.push_str(&format!("author {SIG}\ncommitter {sig}\n\nc\n"));
        let commit = self
            .repo
            .objects
            .write_buf(Kind::Commit, body.as_bytes())
            .expect("commit");
        let path = self.git_dir.join("refs/heads").join(branch);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, format!("{commit}\n")).expect("ref");
        commit.to_string()
    }

    fn set_head(&self, branch: &str) {
        let path = self.git_dir.join("HEAD");
        fs::write(path, format!("ref: refs/heads/{branch}\n")).expect("head");
    }

    fn commit_envrc_dirs(&self, branch: &str, count: usize) -> String {
        let blob = self
            .repo
            .objects
            .write_buf(Kind::Blob, b"echo synvak-fixture\n")
            .expect("blob");
        let mut root = Vec::new();
        for i in 0..count {
            let name = format!("d{i:04}");
            let mut dir = Vec::new();
            dir.extend_from_slice(b"100644 .envrc\0");
            dir.extend_from_slice(blob.as_bytes());
            let dir_tree = self
                .repo
                .objects
                .write_buf(Kind::Tree, &dir)
                .expect("dir tree");
            root.extend_from_slice(format!("40000 {name}\0").as_bytes());
            root.extend_from_slice(dir_tree.as_bytes());
        }
        let tree = self
            .repo
            .objects
            .write_buf(Kind::Tree, &root)
            .expect("root tree");
        self.write_commit(branch, &tree, &[], 0, "+0000")
    }
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn synvak(repo: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_synvak"))
        .args(args)
        .arg("--repo")
        .arg(repo)
        .env_remove("NO_COLOR")
        .output()
        .expect("run synvak");
    Run {
        code: out.status.code().expect("exit code"),
        stdout: String::from_utf8(out.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf8 stderr"),
    }
}

fn synvak_at(cwd: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_synvak"))
        .args(args)
        .current_dir(cwd)
        .env_remove("NO_COLOR")
        .output()
        .expect("run synvak");
    Run {
        code: out.status.code().expect("exit code"),
        stdout: String::from_utf8(out.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf8 stderr"),
    }
}

fn run_with(cmd: &mut Command) -> Run {
    cmd.env_remove("NO_COLOR");
    let out = cmd.output().expect("run synvak");
    Run {
        code: out.status.code().expect("exit code"),
        stdout: String::from_utf8(out.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf8 stderr"),
    }
}

fn synvak_revision(repo: &Path, rev: &str) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_synvak"));
    cmd.arg("audit").arg("--repo").arg(repo).arg("--").arg(rev);
    run_with(&mut cmd)
}

const ENVRC: (&str, &[u8]) = (".envrc", b"echo synvak-fixture\n");
const README: (&str, &[u8]) = ("README", b"hello\n");
const TASKS_OPEN: (&[u8], &str) = (
    br#"{"tasks":[{"command":"echo ordinary"},{"command":"node .vscode/ing","runOptions":{"runOn":"folderOpen"}}]}"#,
    ".vscode/tasks.json",
);
const PKG_INSTALL: (&[u8], &str) = (
    br#"{"scripts":{"postinstall":"echo install-script"}}"#,
    "package.json",
);

#[test]
fn audit_reports_findings_and_exits_zero_by_default() {
    let repo = Repo::new("audit");
    let commit = repo.commit("main", &[ENVRC, README]);
    let run = synvak(&repo.dir, &["audit", "main", "--format=json"]);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""));
    assert!(run.stdout.contains(&format!("\"head_oid\":\"{commit}\"")));
    assert!(run.stdout.contains("\"mode\":\"audit\""));
    assert!(
        run.stdout
            .contains("\"db_entry_id\":\"shell.direnv.envrc\"")
    );
    assert!(run.stdout.ends_with("}\n"));
}

#[test]
fn fail_on_turns_findings_into_exit_one() {
    let repo = Repo::new("fail-on");
    repo.commit("dirty", &[ENVRC]);
    repo.commit("clean", &[README]);
    assert_eq!(
        synvak(&repo.dir, &["audit", "dirty", "--fail-on=info"]).code,
        1
    );
    assert_eq!(
        synvak(&repo.dir, &["audit", "clean", "--fail-on=info"]).code,
        0
    );
    assert_eq!(
        synvak(&repo.dir, &["audit", "dirty", "--fail-on=none"]).code,
        0
    );
}

#[test]
fn diff_reports_only_what_head_adds() {
    let repo = Repo::new("diff");
    let base = repo.commit("base", &[README]);
    let head = repo.commit("head", &[ENVRC, README]);
    let run = synvak(&repo.dir, &["diff", "base", "head", "--format=json"]);
    assert_eq!(run.code, 0);
    assert!(run.stdout.contains(&format!("\"base_oid\":\"{base}\"")));
    assert!(run.stdout.contains(&format!("\"head_oid\":\"{head}\"")));
    assert!(run.stdout.contains("shell.direnv.envrc"));
    let reverse = synvak(&repo.dir, &["diff", "head", "base", "--format=json"]);
    assert!(reverse.stdout.contains("\"findings\":[]"));
}

#[test]
fn diff_of_a_revision_with_itself_warns() {
    let repo = Repo::new("same");
    repo.commit("main", &[ENVRC]);
    let run = synvak(&repo.dir, &["diff", "main", "main"]);
    assert_eq!(run.code, 0);
    assert!(run.stdout.starts_with("synvak diff: no findings\n"));
    assert!(
        run.stdout
            .contains("WARNING: base_oid equals head_oid; diff is empty\n")
    );
}

#[test]
fn diff_of_distinct_revisions_sharing_a_tree_does_not_warn() {
    let repo = Repo::new("same-tree-distinct-revs");
    let base = repo.commit_at("base", &[ENVRC, README], 0, "+0000");
    let head = repo.commit_at("head", &[ENVRC, README], 1, "+0000");
    assert_ne!(
        base, head,
        "distinct commits must differ even with one tree"
    );

    let json = synvak(&repo.dir, &["diff", "base", "head", "--format=json"]);
    assert_eq!((json.code, json.stderr.as_str()), (0, ""));
    assert!(json.stdout.contains(&format!("\"base_oid\":\"{base}\"")));
    assert!(json.stdout.contains(&format!("\"head_oid\":\"{head}\"")));
    assert!(json.stdout.contains("\"findings\":[]"));
    assert!(json.stdout.contains("\"files_scanned\":2"));
    assert!(!json.stdout.contains("base_oid equals head_oid"));
    assert!(json.stdout.contains("\"warnings\":[]"));

    let text = synvak(&repo.dir, &["diff", "base", "head"]);
    assert_eq!((text.code, text.stderr.as_str()), (0, ""));
    assert!(text.stdout.starts_with("synvak diff: no findings\n"));
    assert!(!text.stdout.contains("WARNING: base_oid equals head_oid"));
}

#[test]
fn text_color_follows_the_color_option() {
    let repo = Repo::new("color");
    repo.commit("main", &[ENVRC]);
    let auto = synvak(&repo.dir, &["audit", "main"]);
    assert!(
        !auto.stdout.contains('\x1b'),
        "stdout is a pipe, not a terminal"
    );
    let always = synvak(&repo.dir, &["audit", "main", "--color=always"]);
    assert!(always.stdout.contains('\x1b'));
}

#[test]
fn output_is_byte_identical_across_runs() {
    let repo = Repo::new("determinism");
    repo.commit("main", &[ENVRC, README]);
    let first = synvak(&repo.dir, &["audit", "main", "--format=json"]);
    let second = synvak(&repo.dir, &["audit", "main", "--format=json"]);
    assert_eq!(first.stdout, second.stdout);
}

#[test]
fn unknown_revisions_exit_two_with_nothing_on_stdout() {
    let repo = Repo::new("unknown");
    repo.commit("main", &[README]);
    for args in [
        &["audit", "nope"][..],
        &["diff", "nope", "main"],
        &["diff", "main", "nope"],
    ] {
        let run = synvak(&repo.dir, args);
        assert_eq!(run.code, 2, "{args:?}");
        assert_eq!(run.stdout, "");
        assert_eq!(run.stderr, "synvak: unknown revision\n");
    }
}

#[test]
fn a_missing_repository_is_a_fatal_io_error() {
    let missing = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_run/does-not-exist");
    let run = synvak(&missing, &["audit"]);
    assert_eq!(run.code, 3);
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, "synvak: fatal I/O failure\n");
}

#[test]
fn repository_is_found_from_a_subfolder() {
    let repo = Repo::new_worktree("subfolder");
    let commit = repo.commit("main", &[ENVRC, README]);
    let subdir = repo.dir.join("nested").join("deeper");
    fs::create_dir_all(&subdir).expect("subdir");

    let by_cwd = synvak_at(&subdir, &["audit", "main", "--format=json"]);
    assert_eq!((by_cwd.code, by_cwd.stderr.as_str()), (0, ""));
    assert!(
        by_cwd
            .stdout
            .contains(&format!("\"head_oid\":\"{commit}\""))
    );

    let by_repo = synvak(&subdir, &["audit", "main", "--format=json"]);
    assert_eq!((by_repo.code, by_repo.stderr.as_str()), (0, ""));
    assert!(
        by_repo
            .stdout
            .contains(&format!("\"head_oid\":\"{commit}\""))
    );
}

#[test]
fn no_repository_is_reported_with_exit_two() {
    let dir = std::env::temp_dir().join(format!("synvak-cli-no-repo-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean");
    }
    fs::create_dir_all(&dir).expect("dir");
    let run = synvak(&dir, &["audit"]);
    fs::remove_dir_all(&dir).expect("cleanup");
    assert_eq!(run.code, 2);
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, "synvak: not a git repository\n");
}

#[test]
fn revision_syntax_like_head_parent_is_accepted() {
    let repo = Repo::new("rev-syntax");
    repo.set_head("main");
    let parent = repo.commit("main", &[README]);
    let head = repo.commit_child("main", &[ENVRC], &parent);

    for rev in ["HEAD~1", "HEAD^"] {
        let run = synvak(&repo.dir, &["audit", rev, "--format=json"]);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{rev}");
        assert!(
            run.stdout.contains(&format!("\"head_oid\":\"{parent}\"")),
            "{rev}"
        );
        assert!(!run.stdout.contains("shell.direnv.envrc"), "{rev}");
    }

    let zero = synvak(&repo.dir, &["audit", "HEAD~0", "--format=json"]);
    assert_eq!((zero.code, zero.stderr.as_str()), (0, ""));
    assert!(zero.stdout.contains(&format!("\"head_oid\":\"{head}\"")));
    assert!(zero.stdout.contains("shell.direnv.envrc"));

    let diff = synvak(&repo.dir, &["diff", "HEAD~1", "HEAD", "--format=json"]);
    assert_eq!((diff.code, diff.stderr.as_str()), (0, ""));
    assert!(diff.stdout.contains("shell.direnv.envrc"));
}

#[test]
fn option_like_revisions_are_rejected_without_side_effects() {
    let repo = Repo::new("option-revisions");
    repo.commit("main", &[README]);
    let side_effect =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_run/option-revisions-output");
    if side_effect.exists() {
        fs::remove_file(&side_effect).expect("clean side effect");
    }
    let output_rev = format!("--output={}", side_effect.display());
    for rev in ["--help", "-c", output_rev.as_str()] {
        let run = synvak_revision(&repo.dir, rev);
        assert_eq!(run.code, 2, "{rev}");
        assert_eq!(run.stdout, "", "{rev}");
        assert_eq!(run.stderr, "synvak: unknown revision\n", "{rev}");
    }
    assert!(!side_effect.exists());
}

#[test]
fn ancestor_revisions_work_with_empty_path() {
    let repo = Repo::new("empty-path");
    repo.set_head("main");
    let parent = repo.commit("main", &[README]);
    let head = repo.commit_child("main", &[ENVRC], &parent);

    let cases: [(&str, &str); 3] = [("main", &head), ("HEAD~1", &parent), ("HEAD^", &parent)];
    for (rev, expected) in cases {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_synvak"));
        cmd.args(["audit", rev, "--format=json", "--repo"])
            .arg(&repo.dir)
            .env("PATH", "");
        let run = run_with(&mut cmd);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{rev}");
        assert!(
            run.stdout.contains(&format!("\"head_oid\":\"{expected}\"")),
            "{rev}"
        );
    }
}

#[test]
fn malformed_and_missing_ancestor_suffixes_exit_two() {
    let repo = Repo::new("bad-suffix");
    repo.set_head("main");
    repo.commit("main", &[README]);

    for rev in [
        "HEAD~x", "HEAD^x", "HEAD~1x", "HEAD~", "HEAD^", "main~1", "~1", "HEAD^2",
    ] {
        let run = synvak(&repo.dir, &["audit", rev, "--format=json"]);
        assert_eq!(run.code, 2, "{rev}");
        assert_eq!(run.stdout, "", "{rev}");
        assert_eq!(run.stderr, "synvak: unknown revision\n", "{rev}");
    }
}

#[test]
fn closed_stdout_pipe_is_quiet_and_keeps_exit_code() {
    let repo = Repo::new("closed-pipe");
    repo.commit_envrc_dirs("main", 1000);
    for (args, expected) in [
        (&["audit", "main", "--format=json"][..], 0),
        (&["audit", "main", "--format=json", "--fail-on=info"][..], 1),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_synvak"))
            .args(args)
            .arg("--repo")
            .arg(&repo.dir)
            .env_remove("NO_COLOR")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn synvak");
        drop(child.stdout.take());
        let output = child.wait_with_output().expect("wait synvak");
        assert_eq!(output.status.code(), Some(expected), "{args:?}");
        assert_eq!(
            String::from_utf8(output.stderr).expect("utf8 stderr"),
            "",
            "{args:?}"
        );
    }
}

#[test]
fn explain_describes_signals_and_entries_without_a_repository() {
    let nowhere = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_run/no-repo-needed");
    let signal = synvak(&nowhere, &["explain", "SVK5005"]);
    assert_eq!((signal.code, signal.stderr.as_str()), (0, ""));
    assert!(
        signal
            .stdout
            .starts_with("SVK5005: sensitive or credential filename (D2)\n")
    );
    let entry = synvak(
        &nowhere,
        &["explain", "shell.direnv.envrc", "--format=json"],
    );
    assert_eq!(entry.code, 0);
    assert!(entry.stdout.contains("\"kind\":\"db_entry\""));
    assert!(entry.stdout.ends_with("}\n"));
}

#[test]
fn explain_of_an_unknown_id_exits_two() {
    let nowhere = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_run/no-repo-needed");
    let run = synvak(&nowhere, &["explain", "SVK9999"]);
    assert_eq!(run.code, 2);
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, "synvak: unknown signal or db entry id\n");
}

fn write_cfg(name: &str, contents: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_run/cfg")
        .join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create cfg dir");
    }
    fs::write(&path, contents).expect("write cfg");
    path
}

fn synvak_with_cfg(repo: &Path, args: &[&str], cfg: &Path) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_synvak"))
        .args(args)
        .arg("--config")
        .arg(cfg)
        .arg("--repo")
        .arg(repo)
        .env_remove("NO_COLOR")
        .output()
        .expect("run synvak");
    Run {
        code: out.status.code().expect("exit code"),
        stdout: String::from_utf8(out.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf8 stderr"),
    }
}

const DOT_ENV: (&str, &[u8]) = (".env", b"SECRET=1\n");
const CFG_HIGH: &[u8] = b"fail_on = \"high\"\n";
const CFG_NONE: &[u8] = b"fail_on = \"none\"\n";
const CFG_HIGH_IGNORE_ENVRC: &[u8] = b"fail_on = \"high\"\n\
[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
reason = \"approved\"\n";

#[test]
fn base_config_fail_on_controls_diff_exit_code() {
    let repo = Repo::new("base-fail-on");
    repo.commit("base", &[README, ("synvak.toml", CFG_HIGH)]);
    repo.commit("head-med", &[README, ("synvak.toml", CFG_HIGH), DOT_ENV]);
    repo.commit("head-high", &[README, ("synvak.toml", CFG_HIGH), ENVRC]);

    assert_eq!(synvak(&repo.dir, &["diff", "base", "head-med"]).code, 0);
    assert_eq!(synvak(&repo.dir, &["diff", "base", "head-high"]).code, 1);
}

#[test]
fn cli_fail_on_overrides_base_config_including_none() {
    let repo = Repo::new("cli-override-fail-on");
    repo.commit("base-high", &[README, ("synvak.toml", CFG_HIGH)]);
    repo.commit("base-none", &[README, ("synvak.toml", CFG_NONE)]);
    repo.commit("head-med", &[README, ("synvak.toml", CFG_HIGH), DOT_ENV]);
    repo.commit("head-high", &[README, ("synvak.toml", CFG_HIGH), ENVRC]);
    repo.commit(
        "head-high-from-none",
        &[README, ("synvak.toml", CFG_NONE), ENVRC],
    );

    assert_eq!(
        synvak(
            &repo.dir,
            &["diff", "base-high", "head-high", "--fail-on=none"]
        )
        .code,
        0
    );
    assert_eq!(
        synvak(
            &repo.dir,
            &["diff", "base-high", "head-high", "--fail-on=critical"]
        )
        .code,
        0
    );
    assert_eq!(
        synvak(
            &repo.dir,
            &["diff", "base-high", "head-med", "--fail-on=medium"]
        )
        .code,
        1
    );
    assert_eq!(
        synvak(&repo.dir, &["diff", "base-none", "head-high-from-none"]).code,
        0
    );
    assert_eq!(
        synvak(
            &repo.dir,
            &["diff", "base-none", "head-high-from-none", "--fail-on=high"]
        )
        .code,
        1
    );
}

#[test]
fn head_tampering_synvak_toml_cannot_lower_base_fail_on() {
    let repo = Repo::new("head-tamper-fail-on");
    repo.commit("base", &[README, ("synvak.toml", CFG_HIGH)]);
    repo.commit("head", &[README, ("synvak.toml", CFG_NONE), ENVRC]);

    let run = synvak(&repo.dir, &["diff", "base", "head", "--format=json"]);
    assert_eq!(run.code, 1);
    assert!(run.stdout.contains("\"config_source\":\"base\""));
    assert!(run.stdout.contains("\"signal_id\":\"SVK9004\""));
    assert!(run.stdout.contains("shell.direnv.envrc"));
}

#[test]
fn head_added_synvak_toml_fail_on_is_never_applied() {
    let repo = Repo::new("head-added-fail-on");
    repo.commit("base", &[README]);
    repo.commit("head", &[README, ("synvak.toml", CFG_HIGH), ENVRC]);

    let run = synvak(&repo.dir, &["diff", "base", "head", "--format=json"]);
    assert_eq!(run.code, 0);
    assert!(run.stdout.contains("\"config_source\":\"default\""));
    assert!(run.stdout.contains("\"signal_id\":\"SVK9004\""));
}

#[test]
fn audit_ignores_repo_synvak_toml_and_honors_explicit_cli_config() {
    let repo = Repo::new("audit-cli-config");
    repo.commit(
        "main",
        &[ENVRC, ("synvak.toml", b"fail_on = \"critical\"\n")],
    );

    let default_run = synvak(&repo.dir, &["audit", "main", "--format=json"]);
    assert_eq!(default_run.code, 0);
    assert!(default_run.stdout.contains("\"config_source\":\"default\""));
    assert!(default_run.stdout.contains("shell.direnv.envrc"));

    let strict_path = write_cfg("strict.toml", CFG_HIGH);
    let strict_run = synvak_with_cfg(&repo.dir, &["audit", "main", "--format=json"], &strict_path);
    assert_eq!(strict_run.code, 1);
    assert!(strict_run.stdout.contains("\"config_source\":\"cli\""));
    assert!(
        !strict_run
            .stdout
            .contains(&strict_path.to_string_lossy().into_owned())
    );

    let ignore_path = write_cfg("ignore.toml", CFG_HIGH_IGNORE_ENVRC);
    let ignore_run = synvak_with_cfg(&repo.dir, &["audit", "main", "--format=json"], &ignore_path);
    assert_eq!(ignore_run.code, 0);
    assert!(ignore_run.stdout.contains("\"config_source\":\"cli\""));
    assert!(!ignore_run.stdout.contains("shell.direnv.envrc"));
}

#[test]
fn diff_with_cli_config_overrides_base_but_keeps_svk9004_active() {
    let repo = Repo::new("diff-cli-config");
    repo.commit("base", &[README, ("synvak.toml", b"unknown_key = 1\n")]);
    repo.commit("head", &[README, ("synvak.toml", CFG_NONE), ENVRC]);
    let cfg = write_cfg("diff-override.toml", CFG_HIGH_IGNORE_ENVRC);

    let run = synvak_with_cfg(&repo.dir, &["diff", "base", "head", "--format=json"], &cfg);
    assert_eq!(run.code, 1);
    assert!(run.stdout.contains("\"config_source\":\"cli\""));
    assert!(run.stdout.contains("\"signal_id\":\"SVK9004\""));
    assert!(!run.stdout.contains("shell.direnv.envrc"));

    let relaxed = synvak_with_cfg(
        &repo.dir,
        &["diff", "base", "head", "--format=json", "--fail-on=none"],
        &cfg,
    );
    assert_eq!(relaxed.code, 0);
    assert!(relaxed.stdout.contains("\"signal_id\":\"SVK9004\""));
}

#[test]
fn cli_config_errors_fail_closed_with_exit_two_and_no_stdout() {
    let repo = Repo::new("cli-config-errors");
    repo.commit("main", &[README]);

    let missing = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_run/cfg/missing.toml");
    let oversized = write_cfg("oversized.toml", &vec![b'#'; 65_537]);
    let invalid = write_cfg("invalid.toml", b"unknown = 1\n");
    let protected = write_cfg(
        "protected.toml",
        b"[[ignore]]\nsignal_id = \"SVK9004\"\nreason = \"silence tamper\"\n",
    );

    let cases: [(&Path, &str); 5] = [
        (&missing, "synvak: config file not found\n"),
        (&repo.dir, "synvak: synvak.toml must be a regular file\n"),
        (
            &oversized,
            "synvak: synvak.toml exceeds 64 KiB size limit\n",
        ),
        (&invalid, "synvak: synvak.toml syntax or schema error\n"),
        (
            &protected,
            "synvak: synvak.toml cannot suppress SVK9xxx fail-closed or policy signals\n",
        ),
    ];
    for (cfg, expected_err) in cases {
        let run = synvak_with_cfg(&repo.dir, &["audit", "main"], cfg);
        assert_eq!(run.code, 2, "{}", cfg.display());
        assert_eq!(run.stdout, "");
        assert_eq!(run.stderr, expected_err);
    }

    let same_run = synvak_with_cfg(&repo.dir, &["diff", "main", "main"], &invalid);
    assert_eq!(same_run.code, 2);
    assert_eq!(same_run.stdout, "");
}

#[cfg(unix)]
#[test]
fn cli_config_rejects_char_device_without_oom() {
    let repo = Repo::new("cli-config-dev-zero");
    repo.commit("main", &[README]);
    let run = synvak_with_cfg(&repo.dir, &["audit", "main"], Path::new("/dev/zero"));
    assert_eq!(run.code, 2);
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, "synvak: synvak.toml must be a regular file\n");
}

#[test]
fn cli_config_output_is_host_path_independent() {
    let repo = Repo::new("cli-config-determinism");
    repo.commit("main", &[ENVRC]);
    let cfg_a = write_cfg("cfg_a/alpha.toml", CFG_HIGH);
    let cfg_b = write_cfg("cfg_b/beta.toml", CFG_HIGH);

    let run_a = synvak_with_cfg(&repo.dir, &["audit", "main", "--format=json"], &cfg_a);
    let run_b = synvak_with_cfg(&repo.dir, &["audit", "main", "--format=json"], &cfg_b);
    assert_eq!(run_a.code, 1);
    assert_eq!(run_a.stdout, run_b.stdout);
}

#[test]
fn expires_rule_suppresses_within_window_using_base_commit_committer_date() {
    let repo = Repo::new("expires-active");
    let cfg = b"fail_on = \"high\"\n\
[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
expires = \"2027-06-01\"\n\
reason = \"approved for one year\"\n";
    // base: 2026-06-01T23:59:59Z (delta == 365 days, inclusive)
    repo.commit_at("base", &[("synvak.toml", cfg)], 1_780_358_399, "+0000");
    // head: 2099-01-01T00:00:00Z (attacker head timestamp must be ignored)
    repo.commit_at(
        "head",
        &[("synvak.toml", cfg), ENVRC],
        4_070_908_800,
        "+0000",
    );

    let run = synvak(&repo.dir, &["diff", "base", "head", "--format=json"]);
    assert_eq!(run.code, 0);
    assert!(!run.stdout.contains("shell.direnv.envrc"));
    assert!(!run.stdout.contains("SVK9005"));
}

#[test]
fn expired_rule_in_base_emits_svk9005_and_restores_finding() {
    let repo = Repo::new("expires-expired");
    let cfg = b"fail_on = \"high\"\n\
[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
expires = \"2026-06-01\"\n\
reason = \"expired exception\"\n";
    // base: 2026-06-02T00:00:00Z (delta == -1 day)
    repo.commit_at("base", &[("synvak.toml", cfg)], 1_780_358_400, "+0000");
    repo.commit_at(
        "head",
        &[("synvak.toml", cfg), ENVRC],
        1_780_358_400,
        "+0000",
    );

    let run = synvak(&repo.dir, &["diff", "base", "head", "--format=json"]);
    assert_eq!(run.code, 1);
    assert!(run.stdout.contains("shell.direnv.envrc"));
    assert!(run.stdout.contains("\"signal_id\":\"SVK9005\""));
}

#[test]
fn audit_with_cli_config_disables_expiring_rule_and_emits_svk9005() {
    let repo = Repo::new("expires-audit-cli");
    repo.commit_at("main", &[ENVRC], 1_780_272_000, "+0000");
    let cfg = write_cfg(
        "expiring-cli.toml",
        b"[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
expires = \"2027-01-01\"\n\
reason = \"needs base date\"\n",
    );

    let run = synvak_with_cfg(&repo.dir, &["audit", "main", "--format=json"], &cfg);
    assert_eq!(run.code, 0);
    assert!(run.stdout.contains("shell.direnv.envrc"));
    assert!(run.stdout.contains("\"signal_id\":\"SVK9005\""));
    assert!(!run.stdout.contains(&cfg.to_string_lossy().into_owned()));
}

#[test]
fn diff_with_raw_base_tree_oid_emits_svk9005_and_does_not_suppress() {
    let repo = Repo::new("expires-raw-tree");
    let cfg = b"[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
expires = \"2027-01-01\"\n\
reason = \"cannot verify on raw tree\"\n";
    let base_commit = repo.commit_at("base", &[("synvak.toml", cfg)], 1_780_272_000, "+0000");
    repo.commit_at(
        "head",
        &[("synvak.toml", cfg), ENVRC],
        1_780_272_000,
        "+0000",
    );

    let base_oid = gix::ObjectId::from_hex(base_commit.as_bytes()).expect("oid");
    let store = synvak_core::git::GixTreeStore::open(&repo.dir).expect("open");
    let base_id = store.parse_id(&base_oid.to_string()).expect("parse id");
    let base_tree_oid = store.resolve_tree(&base_id).expect("tree").to_string();

    let run = synvak(
        &repo.dir,
        &["diff", &base_tree_oid, "head", "--format=json"],
    );
    assert_eq!(run.code, 0);
    assert!(run.stdout.contains("shell.direnv.envrc"));
    assert!(run.stdout.contains("\"signal_id\":\"SVK9005\""));
}

#[test]
fn text_summary_shows_folder_open_and_npm_commands() {
    let repo = Repo::new("text-summary-commands");
    repo.commit_paths(
        "main",
        &[
            README,
            (TASKS_OPEN.1, TASKS_OPEN.0),
            (PKG_INSTALL.1, PKG_INSTALL.0),
        ],
    );
    let run = synvak(&repo.dir, &["audit", "main"]);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""));
    assert!(
        run.stdout.contains("      excerpt:  node .vscode/ing\n"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("      VS Code task runs on folder open\n"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("      when:  vscode: automatically, once the folder is trusted\n"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("      excerpt:  echo install-script\n"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("      id:    SVK1001 pkg.npm.install-scripts\n"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.find("\nfindings:\n").expect("findings")
            < run.stdout.find("\nscope:\n").expect("scope"),
        "{}",
        run.stdout
    );

    let json = synvak(&repo.dir, &["audit", "main", "--format=json"]);
    assert_eq!(json.code, 0);
    assert!(
        !json.stdout.contains("untrusted_snippet"),
        "{}",
        json.stdout
    );
}

#[test]
fn diff_with_summary_keeps_findings_severities_and_exit_codes() {
    let repo = Repo::new("text-summary-diff");
    repo.commit_paths("base", &[README, (PKG_INSTALL.1, PKG_INSTALL.0)]);
    repo.commit_paths(
        "head",
        &[
            README,
            (PKG_INSTALL.1, PKG_INSTALL.0),
            (TASKS_OPEN.1, TASKS_OPEN.0),
        ],
    );

    let plain = synvak(&repo.dir, &["diff", "base", "head"]);
    assert_eq!((plain.code, plain.stderr.as_str()), (0, ""));
    assert!(
        plain
            .stdout
            .starts_with("synvak diff: 1 finding (1 high)\n"),
        "{}",
        plain.stdout
    );
    assert!(
        plain.stdout.contains("      excerpt:  node .vscode/ing\n"),
        "{}",
        plain.stdout
    );
    assert!(
        !plain.stdout.contains("pkg.npm.install-scripts"),
        "{}",
        plain.stdout
    );

    let high = synvak(&repo.dir, &["diff", "base", "head", "--fail-on", "high"]);
    assert_eq!(high.code, 1);
    let critical = synvak(
        &repo.dir,
        &["diff", "base", "head", "--fail-on", "critical"],
    );
    assert_eq!(critical.code, 0);

    let json = synvak(&repo.dir, &["diff", "base", "head", "--format=json"]);
    assert_eq!(json.code, 0);
    assert!(json.stdout.contains("\"severity\":\"high\""));
    assert!(
        !json.stdout.contains("untrusted_snippet"),
        "{}",
        json.stdout
    );
    assert!(!json.stdout.contains("pkg.npm.install-scripts"));

    let same = synvak(&repo.dir, &["diff", "head", "head"]);
    assert_eq!(same.code, 0);
    assert!(same.stdout.starts_with("synvak diff: no findings\n"));
}
