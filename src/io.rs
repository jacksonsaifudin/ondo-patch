//! Bounded input and atomic, owner-only output.
//!
//! Rules decide what may happen to money and accounts, so writing one
//! is treated carefully: the new document is written to a fresh
//! temporary file in the same directory with mode 0600, flushed to
//! disk, then renamed over the target. A crash mid-write leaves either
//! the old rule or the new rule, never half of each. Existing files
//! are not overwritten unless the caller explicitly allows it, and
//! symlinks are never followed for writing.

use crate::json::Error;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_INPUT_BYTES: usize = 256 * 1024;

fn err(code: &'static str, message: impl Into<String>) -> Error {
    Error::new(code, message.into())
}

/// Paths in error messages must not smuggle newlines or terminal
/// escapes into logs: control characters become '?'.
fn safe_path(path: &str) -> String {
    path.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Read a whole input document with a hard size bound. The path `-`
/// reads standard input.
pub fn read_bounded(path: &str) -> Result<String, Error> {
    let mut buffer = Vec::new();
    if path == "-" {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock().take(MAX_INPUT_BYTES as u64 + 1);
        handle
            .read_to_end(&mut buffer)
            .map_err(|_| err("io_error", "could not read standard input"))?;
    } else {
        let metadata = std::fs::metadata(path).map_err(|_| {
            err(
                "io_error",
                format!("could not open input file: {}", safe_path(path)),
            )
        })?;
        if !metadata.is_file() {
            return Err(err(
                "io_error",
                format!("input is not a regular file: {}", safe_path(path)),
            ));
        }
        if metadata.len() > MAX_INPUT_BYTES as u64 {
            return Err(err(
                "input_too_large",
                format!("input file exceeds {MAX_INPUT_BYTES} bytes"),
            ));
        }
        let file = std::fs::File::open(path).map_err(|_| {
            err(
                "io_error",
                format!("could not open input file: {}", safe_path(path)),
            )
        })?;
        let mut handle = file.take(MAX_INPUT_BYTES as u64 + 1);
        handle.read_to_end(&mut buffer).map_err(|_| {
            err(
                "io_error",
                format!("could not read input file: {}", safe_path(path)),
            )
        })?;
    }
    if buffer.len() > MAX_INPUT_BYTES {
        return Err(err(
            "input_too_large",
            format!("input exceeds {MAX_INPUT_BYTES} bytes"),
        ));
    }
    String::from_utf8(buffer).map_err(|_| err("malformed_input", "input is not valid UTF-8 text"))
}

/// Exclusive lock for one read-modify-write of a rule file, so that a
/// concurrent `approve` cannot overwrite a `revoke` that already
/// reported success. Released on drop.
pub struct RuleLock(PathBuf);

impl Drop for RuleLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn lock_rule(path: &str) -> Result<RuleLock, Error> {
    let lock = PathBuf::from(format!("{path}.lock"));
    for _ in 0..200 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(_) => return Ok(RuleLock(lock)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => return Err(err("io_error", "could not create the rule lock file")),
        }
    }
    Err(err(
        "io_error",
        format!(
            "rule is locked; if no other command is running, delete {}.lock",
            safe_path(path)
        ),
    ))
}

/// Write `contents` to `path` atomically with mode 0600.
/// Refuses to overwrite an existing file unless `overwrite` is set,
/// and refuses outright when the target is a symlink.
pub fn write_atomic_owner_only(path: &str, contents: &str, overwrite: bool) -> Result<(), Error> {
    let target = Path::new(path);
    if let Ok(metadata) = std::fs::symlink_metadata(target) {
        if metadata.file_type().is_symlink() {
            return Err(err(
                "io_error",
                format!("refusing to write through a symlink: {}", safe_path(path)),
            ));
        }
        if !overwrite {
            return Err(err(
                "output_exists",
                format!(
                    "output file already exists (pass --force to replace it): {}",
                    safe_path(path)
                ),
            ));
        }
    }
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if std::fs::symlink_metadata(&parent)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(err(
            "io_error",
            format!(
                "refusing to write through a symlinked directory: {}",
                safe_path(&parent.display().to_string())
            ),
        ));
    }
    if !parent.is_dir() {
        return Err(err(
            "io_error",
            format!(
                "output directory does not exist: {}",
                safe_path(&parent.display().to_string())
            ),
        ));
    }

    let mut attempt = 0u32;
    let (temp_path, mut temp_file) = loop {
        attempt += 1;
        if attempt > 100 {
            return Err(err("io_error", "could not create a temporary file"));
        }
        let candidate = parent.join(format!(
            ".ondo-patch-{}-{}.tmp",
            std::process::id(),
            attempt
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(err("io_error", "could not create a temporary file")),
        }
    };

    let write_result = (|| -> Result<(), Error> {
        use std::io::Write;
        #[cfg(unix)]
        {
            // Mode 0600 at create is still masked by umask; set it
            // explicitly so the file is owner-only, not 0000 or 0644.
            use std::os::unix::fs::PermissionsExt;
            temp_file
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| err("io_error", "could not set output permissions"))?;
        }
        temp_file
            .write_all(contents.as_bytes())
            .map_err(|_| err("io_error", "could not write the output file"))?;
        temp_file
            .sync_all()
            .map_err(|_| err("io_error", "could not flush the output file"))?;
        drop(temp_file);
        if overwrite {
            std::fs::rename(&temp_path, target).map_err(|_| {
                err(
                    "io_error",
                    format!("could not move output into place: {}", safe_path(path)),
                )
            })?;
        } else {
            // No-replace: hard-link fails if the target appeared
            // after the existence check, where rename would have
            // silently overwritten it.
            match std::fs::hard_link(&temp_path, target) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&temp_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(err(
                        "output_exists",
                        format!(
                            "output file already exists (pass --force to replace it): {}",
                            safe_path(path)
                        ),
                    ));
                }
                Err(_) => {
                    return Err(err(
                        "io_error",
                        format!("could not move output into place: {}", safe_path(path)),
                    ));
                }
            }
        }
        #[cfg(unix)]
        {
            // Make the rename itself durable.
            if let Ok(dir) = std::fs::File::open(&parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    write_result
}
