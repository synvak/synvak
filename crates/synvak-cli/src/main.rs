#![forbid(unsafe_code)]

//! CLI entrypoint for `synvak`.

use std::process::ExitCode;

use synvak_cli::USAGE;
use synvak_cli::args::{Command, parse};

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(invocation) => match invocation.command {
            Command::Help => {
                print!("{USAGE}");
                ExitCode::SUCCESS
            }
            Command::Version => {
                println!("synvak {}", synvak_core::ENGINE_VERSION);
                ExitCode::SUCCESS
            }
            // Analysis is wired in the follow-up PR; until then the commands
            // parse but report that they are unavailable, as a usage error.
            Command::Audit { .. } | Command::Diff { .. } => {
                eprintln!("synvak: analysis commands are not available in this build");
                ExitCode::from(2)
            }
        },
        Err(err) => {
            eprintln!("synvak: {err}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
