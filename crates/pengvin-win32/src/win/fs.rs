//! Host paths and Windows error state the Win32 emulation's callers read directly.
//!
//! On Windows the OS resolves a title's paths itself (case-insensitive, drive letters and all),
//! so `resolve_path` is the identity for well-formed paths instead of the Linux emulation's
//! case-folding walk over a mapped host directory.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

pub type HANDLE = *mut c_void;

pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_PARAMETER: u32 = 87;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    /// To read what is there.
    Existing,
    /// To change, move or delete what is there.
    Change,
    /// To create: parent directories must exist.
    Create,
}

/// The calling thread's Win32 last-error value.
pub fn last_error() -> u32 {
    // SAFETY: no arguments.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

pub fn host_to_win_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Resolves a path the title names to the host path it leads to.
pub fn resolve_path(win_path: &str, mode: ResolveMode) -> Result<PathBuf, u32> {
    if win_path.is_empty() || win_path.contains('\0') {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let path = PathBuf::from(win_path);
    match mode {
        ResolveMode::Existing => {
            if path.exists() {
                Ok(path)
            } else {
                Err(ERROR_FILE_NOT_FOUND)
            }
        }
        ResolveMode::Change | ResolveMode::Create => Ok(path),
    }
}

/// The entry named `name` in `dir`, matching the name whatever its case.
pub(crate) fn entry_on_disk(dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = dir.join(name);
    if direct.exists() {
        return Some(direct);
    }
    std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
        let file = entry.file_name();
        let file = file.to_str()?;
        file.eq_ignore_ascii_case(name).then(|| entry.path())
    })
}
