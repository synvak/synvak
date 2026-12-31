#![forbid(unsafe_code)]

//! CLI entrypoint for `synvak`: the only place that touches the process
//! environment and the standard streams.

use std::io::{ErrorKind, IsTerminal as _, Write as _};
use std::process::ExitCode;

use synvak_cli::USAGE;
use synvak_cli::args::parse;
use synvak_cli::run::{Host, execute};

fn main() -> ExitCode {
    let invocation = match parse(std::env::args_os().skip(1)) {
        Ok(invocation) => invocation,
        Err(err) => {
            eprintln!("synvak: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let host = Host {
        stdout_is_terminal: std::io::stdout().is_terminal(),
        no_color: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
    };
    match execute(&invocation, host) {
        Ok(outcome) => {
            let mut stdout = std::io::stdout().lock();
            if let Err(err) = stdout
                .write_all(outcome.document.as_bytes())
                .and_then(|()| stdout.flush())
            {
                // The reader closing the pipe is normal (`| head`): stay quiet
                // and keep the run's exit code instead of reporting an I/O error.
                if err.kind() != ErrorKind::BrokenPipe {
                    eprintln!("synvak: failed to write output");
                    return ExitCode::from(3);
                }
            }
            ExitCode::from(outcome.exit_code)
        }
        Err(failure) => {
            eprintln!("synvak: {failure}");
            ExitCode::from(failure.exit_code())
        }
    }
}
