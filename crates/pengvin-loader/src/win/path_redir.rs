//! In-process redirection of the title's virtual drive paths (`G:`, `Z:`, `T:`, ...).
//!
//! The title names its package folder `G:\...` and its storage `Z:\...`. Instead of defining
//! session-wide DOS devices (which show up as duplicate drives in Explorer and outlive the
//! process), the Win32 file entry points the title imports are wrapped here so such paths are
//! rewritten to the mapped host folders before the real OS call runs. The mapping table lives in
//! `pengvin_win32::fs` (registered by the HLE file module's `mount_at`).

use std::ffi::{CStr, CString, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryExW};

fn export_of(module: &str, function: &str) -> Option<*const c_void> {
    let wide: Vec<u16> = module.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: NUL-terminated wide module name.
    let mut handle = unsafe { GetModuleHandleW(wide.as_ptr()) };
    if handle.is_null() {
        // SAFETY: NUL-terminated wide module name; no file handle or flags.
        handle = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    }
    if handle.is_null() {
        return None;
    }
    let name = CString::new(function).ok()?;
    // SAFETY: `handle` is a live module and `name` is NUL-terminated.
    let proc = unsafe { GetProcAddress(handle, name.as_ptr().cast()) }?;
    Some(proc as *const () as *const c_void)
}

fn real_for(dll: &str, function: &str) -> Option<*const c_void> {
    let dll = dll.to_ascii_lowercase();
    if dll.starts_with("api-ms-win-core-file") || dll == "kernel32.dll" || dll == "kernelbase.dll" {
        export_of("kernelbase.dll", function).or_else(|| export_of("kernel32.dll", function))
    } else if dll.starts_with("api-ms-win-crt") || dll == "ucrtbase.dll" {
        export_of("ucrtbase.dll", function)
    } else {
        export_of(&dll, function)
    }
}

fn rewrite_wide(path: *const u16) -> Option<Vec<u16>> {
    if path.is_null() {
        return None;
    }
    // SAFETY: the title passes a NUL-terminated wide path.
    let len = (0..32768).take_while(|&i| unsafe { *path.add(i) } != 0).count();
    // SAFETY: `len` units were just read before the NUL.
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(path, len) });
    let mapped = pengvin_win32::fs::rewrite_title_path(&text)?;
    Some(mapped.encode_utf16().chain(std::iter::once(0)).collect())
}

fn rewrite_narrow(path: *const u8) -> Option<CString> {
    if path.is_null() {
        return None;
    }
    // SAFETY: the title passes a NUL-terminated narrow path.
    let text = unsafe { CStr::from_ptr(path.cast()) }.to_string_lossy();
    let mapped = pengvin_win32::fs::rewrite_title_path(&text)?;
    CString::new(mapped).ok()
}

macro_rules! slot {
    ($name:ident) => {
        static $name: AtomicUsize = AtomicUsize::new(0);
    };
}

slot!(R_CREATE_FILE_W);
slot!(R_GET_FILE_ATTRIBUTES_W);
slot!(R_GET_FILE_ATTRIBUTES_A);
slot!(R_GET_FILE_ATTRIBUTES_EX_W);
slot!(R_FIND_FIRST_FILE_W);
slot!(R_CREATE_DIRECTORY_W);
slot!(R_REMOVE_DIRECTORY_W);
slot!(R_DELETE_FILE_W);
slot!(R_MOVE_FILE_EX_W);
slot!(R_SET_FILE_ATTRIBUTES_W);
slot!(R_WSTAT64);
slot!(R_REMOVE);

unsafe extern "win64" fn create_file_w(
    name: *const u16,
    access: u32,
    share: u32,
    sa: *const c_void,
    disposition: u32,
    flags: u32,
    template: *mut c_void,
) -> *mut c_void {
    let real: unsafe extern "win64" fn(*const u16, u32, u32, *const c_void, u32, u32, *mut c_void) -> *mut c_void =
        unsafe { std::mem::transmute(R_CREATE_FILE_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's arguments with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr(), access, share, sa, disposition, flags, template) },
        // SAFETY: forwarding the title's arguments unchanged.
        None => unsafe { real(name, access, share, sa, disposition, flags, template) },
    }
}

unsafe extern "win64" fn get_file_attributes_w(name: *const u16) -> u32 {
    let real: unsafe extern "win64" fn(*const u16) -> u32 =
        unsafe { std::mem::transmute(R_GET_FILE_ATTRIBUTES_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's argument with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr()) },
        // SAFETY: forwarding the title's argument unchanged.
        None => unsafe { real(name) },
    }
}

unsafe extern "win64" fn get_file_attributes_a(name: *const u8) -> u32 {
    let real: unsafe extern "win64" fn(*const u8) -> u32 =
        unsafe { std::mem::transmute(R_GET_FILE_ATTRIBUTES_A.load(Ordering::Relaxed)) };
    match rewrite_narrow(name) {
        // SAFETY: forwarding the title's argument with the rewritten path.
        Some(narrow) => unsafe { real(narrow.as_ptr().cast()) },
        // SAFETY: forwarding the title's argument unchanged.
        None => unsafe { real(name) },
    }
}

unsafe extern "win64" fn get_file_attributes_ex_w(name: *const u16, level: i32, info: *mut c_void) -> i32 {
    let real: unsafe extern "win64" fn(*const u16, i32, *mut c_void) -> i32 =
        unsafe { std::mem::transmute(R_GET_FILE_ATTRIBUTES_EX_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's arguments with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr(), level, info) },
        // SAFETY: forwarding the title's arguments unchanged.
        None => unsafe { real(name, level, info) },
    }
}

unsafe extern "win64" fn find_first_file_w(name: *const u16, data: *mut c_void) -> *mut c_void {
    let real: unsafe extern "win64" fn(*const u16, *mut c_void) -> *mut c_void =
        unsafe { std::mem::transmute(R_FIND_FIRST_FILE_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's arguments with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr(), data) },
        // SAFETY: forwarding the title's arguments unchanged.
        None => unsafe { real(name, data) },
    }
}

unsafe extern "win64" fn create_directory_w(name: *const u16, sa: *const c_void) -> i32 {
    let real: unsafe extern "win64" fn(*const u16, *const c_void) -> i32 =
        unsafe { std::mem::transmute(R_CREATE_DIRECTORY_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's arguments with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr(), sa) },
        // SAFETY: forwarding the title's arguments unchanged.
        None => unsafe { real(name, sa) },
    }
}

unsafe extern "win64" fn remove_directory_w(name: *const u16) -> i32 {
    let real: unsafe extern "win64" fn(*const u16) -> i32 =
        unsafe { std::mem::transmute(R_REMOVE_DIRECTORY_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's argument with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr()) },
        // SAFETY: forwarding the title's argument unchanged.
        None => unsafe { real(name) },
    }
}

unsafe extern "win64" fn delete_file_w(name: *const u16) -> i32 {
    let real: unsafe extern "win64" fn(*const u16) -> i32 =
        unsafe { std::mem::transmute(R_DELETE_FILE_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's argument with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr()) },
        // SAFETY: forwarding the title's argument unchanged.
        None => unsafe { real(name) },
    }
}

unsafe extern "win64" fn move_file_ex_w(existing: *const u16, new: *const u16, flags: u32) -> i32 {
    let real: unsafe extern "win64" fn(*const u16, *const u16, u32) -> i32 =
        unsafe { std::mem::transmute(R_MOVE_FILE_EX_W.load(Ordering::Relaxed)) };
    let existing_w = rewrite_wide(existing);
    let new_w = rewrite_wide(new);
    // SAFETY: forwarding the title's arguments with rewritten paths where mapped.
    unsafe {
        real(
            existing_w.as_ref().map_or(existing, |w| w.as_ptr()),
            new_w.as_ref().map_or(new, |w| w.as_ptr()),
            flags,
        )
    }
}

unsafe extern "win64" fn set_file_attributes_w(name: *const u16, attrs: u32) -> i32 {
    let real: unsafe extern "win64" fn(*const u16, u32) -> i32 =
        unsafe { std::mem::transmute(R_SET_FILE_ATTRIBUTES_W.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's arguments with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr(), attrs) },
        // SAFETY: forwarding the title's arguments unchanged.
        None => unsafe { real(name, attrs) },
    }
}

unsafe extern "win64" fn wstat64(name: *const u16, buf: *mut c_void) -> i32 {
    let real: unsafe extern "win64" fn(*const u16, *mut c_void) -> i32 =
        unsafe { std::mem::transmute(R_WSTAT64.load(Ordering::Relaxed)) };
    match rewrite_wide(name) {
        // SAFETY: forwarding the title's arguments with the rewritten path.
        Some(wide) => unsafe { real(wide.as_ptr(), buf) },
        // SAFETY: forwarding the title's arguments unchanged.
        None => unsafe { real(name, buf) },
    }
}

unsafe extern "win64" fn remove_file(name: *const u8) -> i32 {
    let real: unsafe extern "win64" fn(*const u8) -> i32 =
        unsafe { std::mem::transmute(R_REMOVE.load(Ordering::Relaxed)) };
    match rewrite_narrow(name) {
        // SAFETY: forwarding the title's argument with the rewritten path.
        Some(narrow) => unsafe { real(narrow.as_ptr().cast()) },
        // SAFETY: forwarding the title's argument unchanged.
        None => unsafe { real(name) },
    }
}

macro_rules! bind {
    ($slot:ident, $dll:expr, $function:expr, $wrapper:ident) => {{
        let real = real_for($dll, $function)?;
        $slot.store(real as usize, Ordering::Relaxed);
        Some($wrapper as *const () as *const c_void)
    }};
}

/// A wrapped entry point for one of the title's file imports, or `None` when the import is not
/// path-taking (or the host export could not be found).
pub(super) fn title_export(dll: &str, function: &str) -> Option<*const c_void> {
    let lower = dll.to_ascii_lowercase();
    let core_file = lower.starts_with("api-ms-win-core-file") || lower == "kernel32.dll" || lower == "kernelbase.dll";
    let crt_file = lower.starts_with("api-ms-win-crt-filesystem") || lower == "ucrtbase.dll";
    if core_file {
        match function {
            "CreateFileW" => return bind!(R_CREATE_FILE_W, dll, function, create_file_w),
            "GetFileAttributesW" => return bind!(R_GET_FILE_ATTRIBUTES_W, dll, function, get_file_attributes_w),
            "GetFileAttributesA" => return bind!(R_GET_FILE_ATTRIBUTES_A, dll, function, get_file_attributes_a),
            "GetFileAttributesExW" => return bind!(R_GET_FILE_ATTRIBUTES_EX_W, dll, function, get_file_attributes_ex_w),
            "FindFirstFileW" => return bind!(R_FIND_FIRST_FILE_W, dll, function, find_first_file_w),
            "CreateDirectoryW" => return bind!(R_CREATE_DIRECTORY_W, dll, function, create_directory_w),
            "RemoveDirectoryW" => return bind!(R_REMOVE_DIRECTORY_W, dll, function, remove_directory_w),
            "DeleteFileW" => return bind!(R_DELETE_FILE_W, dll, function, delete_file_w),
            "MoveFileExW" => return bind!(R_MOVE_FILE_EX_W, dll, function, move_file_ex_w),
            "SetFileAttributesW" => return bind!(R_SET_FILE_ATTRIBUTES_W, dll, function, set_file_attributes_w),
            _ => {}
        }
    }
    if crt_file {
        match function {
            "_wstat64" => return bind!(R_WSTAT64, dll, function, wstat64),
            "remove" => return bind!(R_REMOVE, dll, function, remove_file),
            _ => {}
        }
    }
    None
}
