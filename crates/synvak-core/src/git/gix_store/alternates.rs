//! Pre-open and post-open `objects/info/alternates` fail-closed guards.

use std::io::Read as _;
use std::path::Path;

use crate::error::EngineError;

/// Checks standard `objects/info/alternates` locations before `gix::open_opts`
/// so `gix_odb` never eagerly reads alternates, probes host directories, or
/// hangs on a FIFO before failing closed with `GitAlternatesUnsupported`.
///
/// When `<path>/.git` exists, only that git directory (not working-tree files
/// under `<path>/objects/info/alternates`) is checked so a tracked file in the
/// worktree cannot DoS analysis or leak working-tree state into results.
pub(super) fn precheck_alternates(path: &Path) -> Result<(), EngineError> {
    let dot_git = path.join(".git");
    if let Ok(meta) = std::fs::metadata(&dot_git) {
        if meta.is_dir() {
            check_no_alternates(&dot_git.join("objects").join("info").join("alternates"))?;
        } else if meta.is_file()
            && let Some(text) = read_small_text(&dot_git)
            && let Some(rest) = text.trim().strip_prefix("gitdir:")
        {
            let git_dir = path.join(rest.trim());
            check_no_alternates(&git_dir.join("objects").join("info").join("alternates"))?;
            if let Some(common) = read_small_text(&git_dir.join("commondir")) {
                check_no_alternates(
                    &git_dir
                        .join(common.trim())
                        .join("objects")
                        .join("info")
                        .join("alternates"),
                )?;
            }
        }
        return Ok(());
    }
    if dot_git.symlink_metadata().is_ok() {
        return Ok(());
    }
    if std::fs::metadata(path.join("objects")).is_ok_and(|m| m.is_dir()) {
        check_no_alternates(&path.join("objects").join("info").join("alternates"))?;
    }
    Ok(())
}

/// Only a clear "not found" means no alternates; any other failure to check
/// (permissions, a symlink loop, a file in the path) fails closed.
pub(super) fn check_no_alternates(path: &Path) -> Result<(), EngineError> {
    match path.symlink_metadata() {
        Ok(_) => Err(EngineError::GitAlternatesUnsupported),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(EngineError::IoFailure),
    }
}

fn read_small_text(path: &Path) -> Option<String> {
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = String::new();
    file.take(4096).read_to_string(&mut buf).ok()?;
    Some(buf)
}
