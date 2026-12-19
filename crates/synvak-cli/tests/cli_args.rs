//! Command-line grammar: the parser directly, and the built binary for the
//! paths that already produce output (help, version, usage errors).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command as Process;

use synvak_cli::args::{ColorChoice, Command, Format, Invocation, UsageError, parse};
use synvak_core::Severity;

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn ok(list: &[&str]) -> Invocation {
    parse(args(list)).expect("valid command line")
}

fn err(list: &[&str]) -> String {
    parse(args(list))
        .expect_err("invalid command line")
        .to_string()
}

#[test]
fn audit_and_diff_defaults() {
    let audit = ok(&["audit"]);
    assert_eq!(audit.command, Command::Audit { rev: "HEAD".into() });
    assert_eq!(audit.format, Format::Text);
    assert_eq!(audit.fail_on, None);
    assert_eq!(audit.color, ColorChoice::Auto);
    assert_eq!(audit.repo, PathBuf::from("."));
    assert_eq!(audit.config, None);
    assert_eq!(
        ok(&["diff", "main"]).command,
        Command::Diff {
            base: "main".into(),
            head: "HEAD".into()
        }
    );
}

#[test]
fn explain_takes_one_id() {
    assert_eq!(
        ok(&["explain", "SVK1001", "--format=json"]).command,
        Command::Explain {
            id: "SVK1001".into()
        }
    );
    assert_eq!(err(&["explain"]), "missing required argument <ID>");
    assert_eq!(err(&["explain", "a", "b"]), "unexpected argument 'b'");
}

#[test]
fn options_in_both_forms_and_any_position() {
    let inv = ok(&[
        "diff",
        "--format=json",
        "v1.0",
        "--fail-on",
        "high",
        "feature",
        "--color=never",
        "--repo",
        "some/repo",
    ]);
    assert_eq!(
        inv.command,
        Command::Diff {
            base: "v1.0".into(),
            head: "feature".into()
        }
    );
    assert_eq!(inv.format, Format::Json);
    assert_eq!(inv.fail_on, Some(Some(Severity::High)));
    assert_eq!(inv.color, ColorChoice::Never);
    assert_eq!(inv.repo, PathBuf::from("some/repo"));
    assert_eq!(ok(&["audit", "--repo=r"]).repo, PathBuf::from("r"));
    assert_eq!(ok(&["audit", "--fail-on=none"]).fail_on, Some(None));
    assert_eq!(
        ok(&["audit", "--config", "policy.toml"]).config,
        Some(PathBuf::from("policy.toml"))
    );
    assert_eq!(
        ok(&["diff", "main", "--config=a=b.toml"]).config,
        Some(PathBuf::from("a=b.toml"))
    );
}

#[test]
fn double_dash_ends_options() {
    let weird = ok(&["audit", "--", "--weird-ref"]);
    assert_eq!(
        weird.command,
        Command::Audit {
            rev: "--weird-ref".into()
        }
    );
    let cfg_ref = ok(&["audit", "--", "--config"]);
    assert_eq!(
        cfg_ref.command,
        Command::Audit {
            rev: "--config".into()
        }
    );
    assert_eq!(cfg_ref.config, None);
}

#[test]
fn help_and_version_win() {
    for list in [&["help"][..], &["-h"], &["--help"], &["audit", "--help"]] {
        assert_eq!(ok(list).command, Command::Help, "{list:?}");
    }
    for list in [&["version"][..], &["-V"], &["--version"]] {
        assert_eq!(ok(list).command, Command::Version, "{list:?}");
    }
}

#[test]
fn usage_errors_are_typed_and_stable() {
    assert_eq!(parse(Vec::new()), Err(UsageError::MissingCommand));
    let cases: [(&[&str], &str); 14] = [
        (&["scan"], "unknown command 'scan'"),
        (&["audit", "-x"], "unknown option '-x'"),
        (&["audit", "--format"], "option '--format' requires a value"),
        (&["audit", "--repo"], "option '--repo' requires a value"),
        (&["audit", "--repo="], "option '--repo' requires a value"),
        (&["audit", "--config"], "option '--config' requires a value"),
        (
            &["audit", "--config="],
            "option '--config' requires a value",
        ),
        (
            &["audit", "--config", ""],
            "option '--config' requires a value",
        ),
        (
            &["audit", "--config", "a.toml", "--config=b.toml"],
            "option '--config' given more than once",
        ),
        (
            &["audit", "--format=xml"],
            "invalid value 'xml' for option '--format'",
        ),
        (
            &["audit", "--color", "on", "--color", "off"],
            "invalid value 'on' for option '--color'",
        ),
        (
            &["audit", "--format=json", "--format=text"],
            "option '--format' given more than once",
        ),
        (&["diff"], "missing required argument <BASE>"),
        (&["diff", "a", "b", "c"], "unexpected argument 'c'"),
    ];
    for (list, expected) in cases {
        assert_eq!(err(list), expected, "{list:?}");
    }
}

#[test]
fn echoed_arguments_are_escaped() {
    assert_eq!(
        err(&["\x1b]52;c;evil\x07"]),
        "unknown command '\\x1b]52;c;evil\\x07'"
    );
}

#[cfg(unix)]
#[test]
fn repo_path_may_be_non_utf8_but_other_arguments_may_not() {
    use std::os::unix::ffi::OsStringExt;
    let raw = OsString::from_vec(b"repo-\xff".to_vec());
    let inv = parse(vec!["audit".into(), "--repo".into(), raw.clone()]).expect("valid");
    assert_eq!(inv.repo, PathBuf::from(raw.clone()));
    let cfg_inv = parse(vec!["audit".into(), "--config".into(), raw.clone()]).expect("valid");
    assert_eq!(cfg_inv.config, Some(PathBuf::from(raw.clone())));
    assert_eq!(
        parse(vec!["audit".into(), raw]),
        Err(UsageError::NonUtf8Argument)
    );
}

fn synvak(list: &[&str]) -> (i32, String, String) {
    let out = Process::new(env!("CARGO_BIN_EXE_synvak"))
        .args(list)
        .output()
        .expect("run synvak");
    (
        out.status.code().expect("exit code"),
        String::from_utf8(out.stdout).expect("utf8 stdout"),
        String::from_utf8(out.stderr).expect("utf8 stderr"),
    )
}

#[test]
fn binary_prints_help_and_version_on_stdout() {
    let (code, stdout, stderr) = synvak(&["--help"]);
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, synvak_cli::USAGE, "")
    );
    let (code, stdout, _) = synvak(&["--version"]);
    assert_eq!(code, 0);
    assert_eq!(stdout, format!("synvak {}\n", synvak_core::ENGINE_VERSION));
}

#[test]
fn binary_reports_usage_errors_on_stderr_with_exit_2() {
    let (code, stdout, stderr) = synvak(&["scan"]);
    assert_eq!(code, 2);
    assert_eq!(stdout, "");
    assert!(stderr.starts_with("synvak: unknown command 'scan'\n\nUsage: synvak"));
}
