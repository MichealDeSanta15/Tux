//! Module path registry and loader helpers on Windows.
//!
//! Title images mapped by `pengvin-loader` are not in the OS loader's list, so their paths and
//! names are kept here; for real Windows modules the OS answers (`GetModuleFileNameW`,
//! `GetModuleHandleExW`).

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, OnceLock};

pub type BOOL = i32;
pub type HMODULE = *mut c_void;
pub type HANDLE = *mut c_void;

pub const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
pub const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x2;
pub const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;

static MODULE_PATHS: LazyLock<Mutex<HashMap<usize, PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static FORGET_HOOK: OnceLock<fn(usize)> = OnceLock::new();

fn paths() -> std::sync::MutexGuard<'static, HashMap<usize, PathBuf>> {
    MODULE_PATHS.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn register_module_path(base: usize, path: PathBuf) {
    paths().insert(base, path);
}

pub fn set_forget_hook(hook: fn(usize)) {
    let _ = FORGET_HOOK.set(hook);
}

pub fn forget_module_path(base: usize) {
    paths().remove(&base);
    if let Some(hook) = FORGET_HOOK.get() {
        hook(base);
    }
}

fn module_file_name(module: HMODULE) -> Option<PathBuf> {
    if module.is_null() {
        return None;
    }
    let mut buffer = vec![0u16; 1024];
    // SAFETY: a writable buffer for the wide path.
    let len = unsafe {
        windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW(
            module,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    } as usize;
    if len == 0 || len >= buffer.len() {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buffer[..len])))
}

/// The path a module was loaded from: a title image mapped by PengVIn, or a real Windows module.
pub fn module_path(base: usize) -> Option<PathBuf> {
    if let Some(path) = paths().get(&base) {
        return Some(path.clone());
    }
    module_file_name(base as HMODULE)
}

/// The base of the module named `file` (its file name, case-insensitively).
pub fn module_named(file: &str) -> Option<usize> {
    let found = paths()
        .iter()
        .find(|(_, path)| path.file_name().is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(file)))
        .map(|(base, _)| *base);
    if found.is_some() {
        return found;
    }
    let wide: Vec<u16> = file.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: a NUL-terminated wide module name.
    let module = unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(wide.as_ptr()) };
    (!module.is_null()).then_some(module as usize)
}

/// Loader lookups for a name or an address in one of the title's mapped images.
///
/// # Safety
/// `name` follows the Win32 contract for the given `flags` (`FROM_ADDRESS`: an address, otherwise
/// null or a NUL-terminated UTF-16 string); `out` is null or writable.
pub unsafe extern "win64" fn GetModuleHandleExW(flags: u32, name: *const u16, out: *mut *mut c_void) -> BOOL {
    if flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS != 0 {
        let at = name as usize;
        let found = paths().get(&at).map(|_| at).or_else(|| {
            // An address inside a title image: answer the image's base when the registry knows
            // its exact base only. Real modules are handled by the OS below.
            None
        });
        if let Some(base) = found {
            if !out.is_null() {
                // SAFETY: checked non-null.
                unsafe { *out = base as *mut c_void };
            }
            return 1;
        }
    } else if !name.is_null() {
        let len = unsafe { (0..32768).take_while(|&i| *name.add(i) != 0).count() };
        // SAFETY: the caller passes a NUL-terminated string.
        let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name, len) });
        if let Some(base) = module_named(&text) {
            if !paths().contains_key(&base) {
                // The OS knows this module: let it apply the flags (PIN, refcount).
            } else {
                if !out.is_null() {
                    // SAFETY: checked non-null.
                    unsafe { *out = base as *mut c_void };
                }
                return 1;
            }
        }
    }
    // SAFETY: forwarding the caller's Win32 arguments.
    unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleExW(flags, name, out) }
}

pub unsafe extern "win64" fn FreeLibraryAndExitThread(module: HMODULE, code: u32) -> ! {
    // SAFETY: forwarding to the real loader.
    unsafe { windows_sys::Win32::System::LibraryLoader::FreeLibraryAndExitThread(module, code) }
}

#[allow(dead_code)]
fn _assert_path(_: &Path) {}
