//! End-to-end runs of the built binary against real bare repositories:
//! stdout carries only the document, stderr only diagnostics, and exit codes
//! follow ADR-0009 §4.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use gix::objs::{Kind, Write as _};

const SIG: &str = "A <a@example.invalid> 0 +0000";

struct Repo {
    dir: PathBuf,
    repo: gix::Repository,
}

impl Repo {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_run")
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
        Self { dir, repo }
    }

    /// Writes a commit of a flat tree of regular files and points `branch` at it.
    fn commit(&self, branch: &str, files: &[(&str, &[u8])]) -> String {
        let mut files = files.to_vec();
        files.sort_by_key(|(name, _)| *name);
        let mut tree = Vec::new();
        for (name, body) in files {
            let blob = self.repo.objects.write_buf(Kind::Blob, body).expect("blob");
            tree.extend_from_slice(format!("100644 {name}\0").as_bytes());
            tree.extend_from_slice(blob.as_bytes());
        }
        let tree = self
            .repo
            .objects
            .write_buf(Kind::Tree, &tree)
            .expect("tree");
        let body = format!("tree {tree}\nauthor {SIG}\ncommitter {SIG}\n\nc\n");
        let commit = self
            .repo
            .objects
            .write_buf(Kind::Commit, body.as_bytes())
            .expect("commit");
        let path = self.dir.join("refs/heads").join(branch);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, format!("{commit}\n")).expect("ref");
        commit.to_string()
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

const ENVRC: (&str, &[u8]) = (".envrc", b"echo synvak-fixture\n");
const README: (&str, &[u8]) = ("README", b"hello\n");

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
