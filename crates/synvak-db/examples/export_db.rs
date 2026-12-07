//! Exports the embedded canonical `synvak-db.json` to stdout (ADR-0005).
//!
//! Used by the release pipeline to attach `synvak-db.json` alongside binaries
//! without committing generated build artifacts to the repository.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let db = match synvak_db::Db::embedded() {
        Ok(db) => db,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: embedded database is invalid: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = io::stdout().write_all(db.canonical_json().as_bytes()) {
        let _ = writeln!(io::stderr(), "error: failed to write synvak-db.json: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
