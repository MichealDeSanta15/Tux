//! Thread helpers for host-side callers. On Windows the title's threads are native threads with
//! real TEBs, so spawning needs no emulation; only the API shape is kept.

use std::cell::Cell;
use std::io;
use std::sync::OnceLock;
use std::thread::JoinHandle;

use pengvin_linux::thread::Class;

thread_local! {
    static LAST_ERROR: Cell<u32> = const { Cell::new(0) };
}

pub fn set_last_error(code: u32) {
    LAST_ERROR.with(|e| e.set(code));
}

pub fn get_last_error() -> u32 {
    LAST_ERROR.with(Cell::get)
}

/// The description a thread was given (`SetThreadDescription`), if any.
pub fn description_for_tid(tid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetThreadDescription, OpenThread, THREAD_QUERY_LIMITED_INFORMATION};
    // SAFETY: OpenThread returns a new handle or null for a dead/unknown thread id.
    let handle = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, tid) };
    if handle.is_null() {
        return None;
    }
    let mut wide: *mut u16 = std::ptr::null_mut();
    // SAFETY: valid out-pointer; `wide` is a CoTaskMem-style allocation freed below.
    let hr = unsafe { GetThreadDescription(handle, &mut wide) };
    let mut text = None;
    if hr >= 0 && !wide.is_null() {
        // SAFETY: `wide` is a NUL-terminated string from GetThreadDescription.
        let len = unsafe { (0..32768).take_while(|&i| *wide.add(i) != 0).count() };
        let slice = unsafe { std::slice::from_raw_parts(wide, len) };
        let s = String::from_utf16_lossy(slice);
        if !s.is_empty() {
            text = Some(s);
        }
        // SAFETY: the buffer came from the API and is ours.
        unsafe { LocalFree(wide.cast()) };
    }
    // SAFETY: the handle came from OpenThread.
    unsafe { CloseHandle(handle) };
    text
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

/// Starts a title thread (a thread of the title's own code) running `f`.
pub fn spawn_title_thread<F, T>(
    name: &str,
    stack: usize,
    f: F,
) -> io::Result<JoinHandle<Result<T, u32>>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    spawn_with_teb(Class::Title { priority: 0 }, name, stack, f)
}

/// Starts a thread of `class` with its own TEB (every native Windows thread has one).
pub fn spawn_with_teb<F, T>(
    class: Class,
    name: &str,
    stack: usize,
    f: F,
) -> io::Result<JoinHandle<Result<T, u32>>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    pengvin_linux::thread::spawn(class, name, stack, move || Ok(f()))
}

#[allow(dead_code)]
fn _unused(_: OnceLock<()>) {}
