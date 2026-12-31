//! Repository root discovery for the CLI.
//!
//! Object access stays in `synvak-core`; this module only walks from the
//! requested path to the worktree or bare root handled by `GixTreeStore`.

use std::fs;
use std::path::{Path, PathBuf};

use synvak_core::EngineError;

use crate::run::Failure;

/// Finds the worktree or bare repository root containing `path`, or reports
/// that `path` is not inside a git repository.
///
/// The canonical path is returned unchanged, including on Windows where it
/// keeps long-path and volume-GUID support.
///
/// # Errors
///
/// Returns [`Failure::Engine`]`(`[`EngineError::IoFailure`]`)` when `path` is
/// missing, unreadable, or not a directory, and [`Failure::NotAGitRepository`]
/// when no ancestor contains a `.git` entry and `path` is not a bare git dir.
pub(crate) fn find_root(path: &Path) -> Result<PathBuf, Failure> {
    let meta = fs::metadata(path).map_err(|_| Failure::Engine(EngineError::IoFailure))?;
    if !meta.is_dir() {
        return Err(Failure::Engine(EngineError::IoFailure));
    }
    let start = fs::canonicalize(path).map_err(|_| Failure::Engine(EngineError::IoFailure))?;
    if is_git_dir(&start) {
        return Ok(start);
    }
    for dir in start.ancestors() {
        if dir.join(".git").exists() {
            return Ok(dir.to_path_buf());
        }
    }
    Err(Failure::NotAGitRepository)
}

fn is_git_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

#[cfg(test)]
mod tests;
