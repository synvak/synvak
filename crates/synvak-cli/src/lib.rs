#![forbid(unsafe_code)]

//! Library half of the `synvak` CLI: argument parsing, usage text, and the
//! run logic, kept out of `main.rs` so integration tests can exercise them.

pub mod args;
mod config_file;
mod repository;
pub mod run;

/// Usage text printed for `--help`, and after a usage error on `stderr`.
pub const USAGE: &str = "\
Usage: synvak <command> [options]

Commands:
  audit [REV]           Analyze every file in REV (default: HEAD)
  diff <BASE> [HEAD]    Analyze what HEAD (default: HEAD) adds to BASE
  explain <ID>          Describe a signal (SVK1001) or a db entry id
  help                  Print this help
  version               Print the version

Revisions accept a full object id, a reference name (HEAD, main, v1.0,
refs/heads/main), or ancestor suffixes ~N and ^N (HEAD~1, HEAD^).

Options:
  --format <text|json>  Output format on stdout (default: text)
  --fail-on <SEVERITY>  Exit 1 if a finding is at least SEVERITY:
                        none, info, low, medium, high, critical
                        (default: policy fail_on, or none)
  --config <PATH>       Use an explicit synvak.toml policy file
                        (replaces base synvak.toml; audit reads no
                        policy without it)
  --color <WHEN>        Color text output: never, auto, always
                        (default: auto; NO_COLOR disables auto)
  --repo <PATH>         Repository to analyze (default: .)
                        Parent folders are searched for .git
  -h, --help            Print this help
  -V, --version         Print the version

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage, config, or
repository error, 3 fatal I/O error.
";
