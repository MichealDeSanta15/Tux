//! Minimal dynamic-library loading: `dlopen` on Unix, `LoadLibrary` on Windows.

use std::ffi::{CStr, OsStr, c_char, c_void};

pub fn open(path: &OsStr) -> *mut c_void {
    imp::open(path)
}

/// # Safety
/// `name` is a NUL-terminated library name; `flags` are `RTLD_*` flags (ignored on Windows).
pub unsafe fn open_raw(name: *const c_char, flags: i32) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe { imp::open_raw(name, flags) }
}

/// # Safety
/// `handle` came from [`open`] and `name` is a NUL-terminated symbol name.
pub unsafe fn symbol(handle: *mut c_void, name: &CStr) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe { imp::symbol(handle, name) }
}

pub fn close(handle: *mut c_void) {
    imp::close(handle)
}

pub fn error() -> String {
    imp::error()
}

#[cfg(unix)]
mod imp {
    use std::ffi::{CStr, OsStr, c_char, c_void};

    pub fn open(path: &OsStr) -> *mut c_void {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(path.as_bytes()) else { return std::ptr::null_mut() };
        // SAFETY: NUL-terminated path.
        unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) }
    }

    pub unsafe fn open_raw(name: *const c_char, flags: i32) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe { libc::dlopen(name, flags) }
    }

    pub unsafe fn symbol(handle: *mut c_void, name: &CStr) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe { libc::dlsym(handle, name.as_ptr()) }
    }

    pub fn close(handle: *mut c_void) {
        // SAFETY: a handle from `open`.
        unsafe { libc::dlclose(handle) };
    }

    pub fn error() -> String {
        // SAFETY: dlerror returns null or a thread-local terminated string.
        let error = unsafe { libc::dlerror() };
        if error.is_null() {
            "the library could not be loaded".into()
        } else {
            // SAFETY: non-null, NUL-terminated.
            unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned()
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::{CStr, OsStr, c_char, c_void};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    pub fn open(path: &OsStr) -> *mut c_void {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated wide path.
        unsafe { LoadLibraryW(wide.as_ptr()) }
    }

    pub unsafe fn open_raw(name: *const c_char, _flags: i32) -> *mut c_void {
        if name.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: caller passes a NUL-terminated narrow name.
        let text = unsafe { CStr::from_ptr(name) }.to_string_lossy();
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated wide path.
        unsafe { LoadLibraryW(wide.as_ptr()) }
    }

    pub unsafe fn symbol(handle: *mut c_void, name: &CStr) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe { GetProcAddress(handle, name.as_ptr()) }
    }

    pub fn close(handle: *mut c_void) {
        // SAFETY: a handle from `open`.
        unsafe { FreeLibrary(handle) };
    }

    pub fn error() -> String {
        // SAFETY: no arguments.
        let code = unsafe { GetLastError() };
        if code == 0 {
            "the library could not be loaded".into()
        } else {
            std::io::Error::from_raw_os_error(code as i32).to_string()
        }
    }
}
