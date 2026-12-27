//! Host paths and Windows error state the Win32 emulation's callers read directly.
//!
//! On Windows the OS resolves a title's paths itself (case-insensitive, drive letters and all),
//! so `resolve_path` is the identity for well-formed paths instead of the Linux emulation's
//! case-folding walk over a mapped host directory.

use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub type HANDLE = *mut c_void;

pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_HANDLE_EOF: u32 = 38;
pub const ERROR_WAIT_TIMEOUT: u32 = 1460;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    /// To read what is there.
    Existing,
    /// To change, move or delete what is there.
    Change,
    /// To create: parent directories must exist.
    Create,
}

/// The calling thread's Win32 last-error value, as the HLE layer's `set_last_error` records it.
pub fn last_error() -> u32 {
    crate::thread::get_last_error()
}

pub fn host_to_win_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

struct Shadow {
    original: PathBuf,
    copy: PathBuf,
}

static SHADOW: OnceLock<Shadow> = OnceLock::new();

/// Maps reads of `from` to `to` (the title's settings shadow), as far as host-side resolution
/// goes. Real title file opens will need an import hook before this is seen by the title.
pub fn redirect(from: &Path, to: &Path) -> io::Result<()> {
    let shadow = Shadow { original: from.canonicalize()?, copy: to.canonicalize()? };
    if shadow.original == shadow.copy {
        return Err(io::Error::other("the shadow names the original file"));
    }
    SHADOW
        .set(shadow)
        .map_err(|_shadow| io::Error::other("a settings shadow is already installed"))
}

/// Resolves a path the title names to the host path it leads to.
pub fn resolve_path(win_path: &str, mode: ResolveMode) -> Result<PathBuf, u32> {
    if win_path.is_empty() || win_path.contains('\0') {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mapped = rewrite_title_path(win_path);
    let win_path = mapped.as_deref().unwrap_or(win_path);
    let path = PathBuf::from(win_path);
    match mode {
        ResolveMode::Existing => {
            if let Some(shadow) = SHADOW.get()
                && path.canonicalize().ok().as_ref() == Some(&shadow.original)
            {
                return Ok(shadow.copy.clone());
            }
            if path.exists() {
                Ok(path)
            } else {
                Err(ERROR_FILE_NOT_FOUND)
            }
        }
        ResolveMode::Change | ResolveMode::Create => Ok(path),
    }
}

/// A host OS error as a Win32 error code.
pub fn io_error_to_win32(error: &io::Error) -> u32 {
    if let Some(code) = error.raw_os_error() {
        return code as u32;
    }
    match error.kind() {
        io::ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
        io::ErrorKind::PermissionDenied => ERROR_ACCESS_DENIED,
        io::ErrorKind::AlreadyExists => ERROR_ALREADY_EXISTS,
        io::ErrorKind::InvalidInput => ERROR_INVALID_PARAMETER,
        io::ErrorKind::TimedOut => ERROR_WAIT_TIMEOUT,
        io::ErrorKind::UnexpectedEof => ERROR_HANDLE_EOF,
        _ => ERROR_INVALID_PARAMETER,
    }
}

/// Free, total and total-free bytes on the volume holding `dir`.
pub fn disk_space(dir: &Path) -> Result<(u64, u64, u64), u32> {
    let wide: Vec<u16> = dir
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let (mut available, mut total, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: NUL-terminated path and three valid out-pointers.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            &mut total,
            &mut free,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok((available, total, free))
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

// ---------------------------------------------------------------------------
// Drive mappings and the HLE file layer's handle table
// ---------------------------------------------------------------------------

use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use crate::file_hooks;

pub const INVALID_HANDLE_VALUE: HANDLE = usize::MAX as HANDLE;

static DRIVES: LazyLock<Mutex<HashMap<char, PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Maps drive `letter` (e.g. `G:`) to `root`. This is process-private: nothing is installed in
/// the OS, so the drive never shows up in Explorer or outlives the process. Title calls that name
/// `letter` are rewritten to the host folder by [`rewrite_title_path`] (the loader's file-API
/// hooks and the HLE file layer).
pub fn define_drive(letter: char, root: &Path) -> io::Result<()> {
    let letter = letter.to_ascii_uppercase();
    if !letter.is_ascii_uppercase() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a drive letter"));
    }
    let rooted = root.canonicalize()?;
    // `Path::strip_prefix(r"\\?\")` never matches a verbatim disk path (`\\?\D:\...`): its
    // components start with a disk prefix, not an empty verbatim prefix. Strip it as text.
    let canonical = rooted.to_string_lossy().into_owned();
    let stripped = canonical.strip_prefix(r"\\?\").unwrap_or(&canonical);
    let stripped = stripped.trim_end_matches('\\');
    let rooted = PathBuf::from(if stripped.is_empty() { "\\" } else { stripped });
    DRIVES.lock().unwrap_or_else(|e| e.into_inner()).insert(letter, rooted);
    Ok(())
}

/// Whether `letter` (`X:`) is already taken by a real logical drive or a virtual mapping.
pub fn drive_in_use(letter: char) -> bool {
    let letter = letter.to_ascii_uppercase();
    if DRIVES.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&letter) {
        return true;
    }
    let bit = 1u32 << (letter as u8 - b'A');
    // SAFETY: no arguments; returns the bitmask of logical drives.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() & bit != 0 }
}

/// Rewrites a title path whose drive letter is virtual (`G:\...`, `G:/...`, `\??\G:\...`,
/// `\\?\G:\...`) to the mapped host folder, normalizing `/` to `\`. `None` when the path does not
/// start with a virtual drive (host paths, UNC paths, relative paths).
pub fn rewrite_title_path(path: &str) -> Option<String> {
    let rest = path
        .strip_prefix(r"\??\")
        .or_else(|| path.strip_prefix(r"\\?\"))
        .unwrap_or(path);
    let bytes = rest.as_bytes();
    if bytes.len() < 2 || bytes[1] != b':' {
        return None;
    }
    let letter = (bytes[0] as char).to_ascii_uppercase();
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    let tail = &rest[2..];
    if !tail.is_empty() && !tail.starts_with('\\') && !tail.starts_with('/') {
        return None;
    }
    let root = drive_root(letter)?;
    let mut out = root.to_string_lossy().into_owned();
    if !out.ends_with('\\') {
        out.push('\\');
    }
    for part in tail.trim_start_matches(['\\', '/']).split(['\\', '/']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(part);
    }
    Some(out)
}

/// The host folder a drive letter was mapped to by [`define_drive`].
pub fn drive_root(letter: char) -> Option<PathBuf> {
    DRIVES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&letter.to_ascii_uppercase())
        .cloned()
}

/// The HLE file layer registers its failed-read look here; native Windows reads do not report
/// through this path yet.
pub fn on_failed_read(_look: fn(&FailedRead<'_>) -> bool) {}

/// A mod file watcher's view of one read that failed (for diagnostics parity with Linux).
pub struct FailedRead<'a> {
    pub file: &'a File,
    pub path: &'a Path,
    pub from_mod: bool,
    pub offset: u64,
    pub len: usize,
    pub failure: ReadFailure,
}

pub enum ReadFailure {
    Disk(io::Error),
    Mod,
}

/// One open file as DirectStorage's HLE sees it.
pub struct Opened {
    pub file: File,
    pub name: String,
    pub edited: bool,
}

struct HleOpen {
    file: File,
    name: String,
    claims: Option<Arc<file_hooks::Claims>>,
    shown: bool,
}

static HLE_FILES: LazyLock<Mutex<HashMap<usize, Arc<HleOpen>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_HLE_HANDLE: AtomicUsize = AtomicUsize::new(0x4000);

/// Opens a file for the HLE file layer (DirectStorage) from Win32 `CreateFile` arguments and
/// returns a handle token, or the Win32 error code.
pub fn hle_open(win_path: &str, access: u32, disposition: u32) -> Result<HANDLE, u32> {
    const GENERIC_WRITE: u32 = 0x4000_0000;
    let mode = match disposition {
        1 | 2 | 4 | 5 => ResolveMode::Change,
        _ => ResolveMode::Existing,
    };
    let path = resolve_path(win_path, mode)?;
    let write = access & GENERIC_WRITE != 0;
    let mut options = std::fs::OpenOptions::new();
    match disposition {
        1 => {
            options.write(true).create_new(true);
        }
        2 => {
            options.write(true).create(true).truncate(true);
        }
        3 => {
            options.read(true);
        }
        4 => {
            options.read(true).write(true).create(true);
        }
        5 => {
            options.write(true).truncate(true);
        }
        _ => return Err(ERROR_INVALID_PARAMETER),
    }
    if write && disposition == 3 {
        options.write(true);
    }
    let file = options.open(&path).map_err(|error| io_error_to_win32(&error))?;
    let len = file.metadata().map_or(0, |meta| meta.len());
    let name = win_path.to_owned();
    let claims = file_hooks::claim(&name, len);
    let handle = NEXT_HLE_HANDLE.fetch_add(1, Ordering::Relaxed);
    HLE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(handle, Arc::new(HleOpen { file, name, claims, shown: false }));
    Ok(handle as HANDLE)
}

fn hle_entry(handle: HANDLE) -> Option<Arc<HleOpen>> {
    HLE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(handle as usize))
        .cloned()
}

/// Clones the open file under `handle` (a handle from [`hle_open`]) for diagnostics.
pub fn opened(handle: HANDLE) -> Option<Opened> {
    let entry = hle_entry(handle)?;
    Some(Opened {
        file: entry.file.try_clone().ok()?,
        name: entry.name.clone(),
        edited: entry.shown || entry.claims.is_some(),
    })
}

/// Takes the file out of the HLE handle table, returning it with its mod claims and overlay flag.
pub fn take_std_file_claimed(handle: HANDLE) -> Option<(File, Option<Arc<file_hooks::Claims>>, bool)> {
    let entry = HLE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(handle as usize))?;
    let file = entry.file.try_clone().ok()?;
    let claims = entry.claims.clone();
    Some((file, claims, entry.shown))
}

/// Closes a handle from [`hle_open`].
pub fn hle_close(handle: HANDLE) {
    HLE_FILES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(handle as usize));
}

/// Locks byte 0 of `file` exclusively without waiting; whether the lock was taken.
pub fn try_lock_exclusive(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: zeroed OVERLAPPED is valid for a synchronous exclusive lock request.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: a live file handle and a valid overlapped structure.
    unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        ) != 0
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "FindClose"]
    fn FindCloseRaw(handle: HANDLE) -> i32;
    #[link_name = "GetCurrentDirectoryW"]
    fn GetCurrentDirectoryWRaw(len: u32, buffer: *mut u16) -> u32;
}

/// Closes a file-search handle opened by `FindFirstFile*`.
///
/// # Safety
/// `handle` is null or a live find handle.
pub unsafe extern "win64" fn FindClose(handle: HANDLE) -> i32 {
    // SAFETY: forwarding to the OS.
    unsafe { FindCloseRaw(handle) }
}

/// Fills `buffer` with the process's current directory as UTF-16; the length excluding the NUL.
///
/// # Safety
/// `buffer` is null or writable for `len` `u16`s.
pub unsafe extern "win64" fn GetCurrentDirectoryW(len: u32, buffer: *mut u16) -> u32 {
    // SAFETY: forwarding to the OS.
    unsafe { GetCurrentDirectoryWRaw(len, buffer) }
}
