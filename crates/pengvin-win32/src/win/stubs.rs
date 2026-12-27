//! Host DLL export lookup on Windows, and the `HRESULT` alias the HLE modules share.
//!
//! On Linux `stubs` answers thousands of Win32 functions with little emulated bodies; on Windows
//! the real system DLLs answer them, so only the name lookup remains.

use std::ffi::CString;

pub type HRESULT = i32;

/// Resolves `dll!name` through the Windows loader, loading `dll` if it is not loaded yet.
pub fn resolve(dll: &str, name: &str) -> Option<usize> {
    let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: a NUL-terminated wide module name.
    let mut module = unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(wide.as_ptr()) };
    if module.is_null() {
        // SAFETY: a NUL-terminated wide module name; the standard search path applies.
        module = unsafe {
            windows_sys::Win32::System::LibraryLoader::LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0)
        };
    }
    if module.is_null() {
        return None;
    }
    let name = CString::new(name).ok()?;
    // SAFETY: a live module handle and a NUL-terminated export name.
    let proc = unsafe { windows_sys::Win32::System::LibraryLoader::GetProcAddress(module, name.as_ptr().cast()) }?;
    Some(proc as usize)
}
