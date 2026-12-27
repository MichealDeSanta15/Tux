//! The file layer on Windows: the OS's kernel32 and ucrtbase answer the title's file imports
//! natively (the loader's import hooks rewrite the title's virtual drive paths in-process, so no
//! DOS device or drive letters are installed in the OS). What remains is the drive mapping
//! table and the Win32-shaped opener the DirectStorage HLE calls.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::path::Path;

use pengvin_win32::fs::{self, HANDLE};

use crate::HleModule;

const ERROR_INVALID_PARAMETER: u32 = 87;

/// Maps `root` to the first free drive letter from `Z:` down, answering the letter.
pub(crate) fn mount(root: &Path) -> Option<char> {
    for letter in (b'N'..=b'Z').rev().map(char::from) {
        if fs::drive_in_use(letter) {
            continue;
        }
        if let Err(why) = fs::define_drive(letter, root) {
            tracing::debug!(drive = %letter, root = %root.display(), %why, "virtual drive not mapped");
            continue;
        }
        tracing::info!(drive = %letter, root = %root.display(), "virtual drive");
        return Some(letter);
    }
    None
}

/// Maps a fixed drive letter (`G:` for the title package, `T:` for temporary files).
pub fn mount_at(letter: char, root: &Path) {
    let letter = letter.to_ascii_uppercase();
    if !letter.is_ascii_uppercase() {
        return;
    }
    match fs::define_drive(letter, root) {
        Ok(()) => tracing::info!(drive = %letter, root = %root.display(), "virtual drive"),
        Err(why) => tracing::warn!(drive = %letter, root = %root.display(), %why, "virtual drive not mapped"),
    }
}

/// Reads a NUL-terminated UTF-16 title path.
unsafe fn wide_text(path: *const u16) -> Option<String> {
    if path.is_null() {
        return None;
    }
    // SAFETY: the caller passes a NUL-terminated string.
    let len = unsafe { (0..32768).take_while(|&i| *path.add(i) != 0).count() };
    // SAFETY: `len` units were just read before the NUL.
    Some(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(path, len) }))
}

/// Opens a file for the DirectStorage HLE, with the Win32 calling convention and argument order.
pub(crate) extern "win64" fn CreateFileW(
    path: *const u16,
    access: u32,
    _share: u32,
    _security: *const c_void,
    disposition: u32,
    _flags: u32,
    _template: HANDLE,
) -> HANDLE {
    let Some(name) = (unsafe { wide_text(path) }) else {
        pengvin_win32::thread::set_last_error(ERROR_INVALID_PARAMETER);
        return fs::INVALID_HANDLE_VALUE;
    };
    match fs::hle_open(&name, access, disposition) {
        Ok(handle) => handle,
        Err(code) => {
            pengvin_win32::thread::set_last_error(code);
            fs::INVALID_HANDLE_VALUE
        }
    }
}

/// `GetFileAttributesExW` over host metadata, answering whether the file exists and its size.
pub(crate) extern "win64" fn GetFileAttributesExW(path: *const u16, _level: i32, info: *mut c_void) -> i32 {
    #[repr(C)]
    struct Attributes {
        attributes: u32,
        creation: u64,
        access: u64,
        write: u64,
        size_high: u32,
        size_low: u32,
    }
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    let Some(name) = (unsafe { wide_text(path) }) else {
        pengvin_win32::thread::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if info.is_null() {
        pengvin_win32::thread::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let name = fs::rewrite_title_path(&name).unwrap_or(name);
    let meta = match std::fs::metadata(&name) {
        Ok(meta) => meta,
        Err(error) => {
            pengvin_win32::thread::set_last_error(fs::io_error_to_win32(&error));
            return 0;
        }
    };
    let len = meta.len();
    let attributes = if meta.is_dir() { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_NORMAL };
    // SAFETY: the caller lends a writable WIN32_FILE_ATTRIBUTE_DATA at `info`.
    unsafe {
        (info as *mut Attributes).write(Attributes {
            attributes,
            creation: 0,
            access: 0,
            write: 0,
            size_high: (len >> 32) as u32,
            size_low: len as u32,
        });
    }
    1
}

/// No DLLs are served: the real Windows DLLs handle the title's file imports.
pub(crate) fn module() -> HleModule {
    HleModule { name: "files", dlls: &[], exports: Vec::new() }
}
