//! Safe, bounded host file loader for CLI `--config <PATH>` (ADR-0007).

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::Path;

use synvak_core::config::MAX_CONFIG_FILE_BYTES;
use synvak_core::{BaseConfig, ConfigError, EngineError};

use crate::run::Failure;

/// Reads and validates a user-supplied `--config` file with strict file-type
/// and size bounds before allocating memory, never leaking host paths or raw
/// OS error strings.
///
/// # Errors
///
/// Returns [`Failure::ConfigNotFound`] (exit 2) if `path` does not exist,
/// [`Failure::Engine`]`(`[`EngineError::InvalidConfig`]`)` (exit 2) if `path`
/// is not a regular file, exceeds [`MAX_CONFIG_FILE_BYTES`], or violates
/// `BaseConfig` schema rules, and [`Failure::Engine`]`(`[`EngineError::IoFailure`]`)`
/// (exit 3) on other host I/O errors.
pub(crate) fn load_cli_config(path: &Path) -> Result<BaseConfig, Failure> {
    // Stat before open so FIFOs or blocking device nodes fail closed without blocking.
    // `fs::metadata` follows host symlinks (e.g. Nix store / macOS `/var`) while
    // rejecting directories, FIFOs, sockets, and devices.
    let meta = fs::metadata(path).map_err(map_io_error)?;
    check_regular_and_size(&meta)?;

    let file = File::open(path).map_err(map_io_error)?;
    // Re-check opened descriptor to narrow TOCTOU swaps.
    let fd_meta = file.metadata().map_err(map_io_error)?;
    check_regular_and_size(&fd_meta)?;

    let cap = usize::try_from(fd_meta.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    // Bound read to MAX_CONFIG_FILE_BYTES + 1 in case the file grows mid-read
    // or reports size 0 (e.g. virtual procfs files).
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(map_io_error)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_FILE_BYTES {
        return Err(Failure::Engine(EngineError::InvalidConfig(
            ConfigError::TooLarge,
        )));
    }

    BaseConfig::parse_from_cli(&bytes)
        .map_err(|err| Failure::Engine(EngineError::InvalidConfig(err)))
}

fn check_regular_and_size(meta: &fs::Metadata) -> Result<(), Failure> {
    if !meta.is_file() {
        return Err(Failure::Engine(EngineError::InvalidConfig(
            ConfigError::NotRegularFile,
        )));
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(Failure::Engine(EngineError::InvalidConfig(
            ConfigError::TooLarge,
        )));
    }
    Ok(())
}

fn map_io_error(err: std::io::Error) -> Failure {
    match err.kind() {
        ErrorKind::NotFound | ErrorKind::NotADirectory => Failure::ConfigNotFound,
        _ => Failure::Engine(EngineError::IoFailure),
    }
}
