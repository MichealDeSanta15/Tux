//! Synchronization objects on Windows: real Win32 events (so the title and the OS agree on every
//! handle) with a shadow `pengvin_linux::wait::Event` per created event, so GPU fence waits can
//! resolve an event handle to the same signal.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use pengvin_linux::wait::Event;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;

pub const FALSE: BOOL = 0;
pub const TRUE: BOOL = 1;

pub const WAIT_OBJECT_0: u32 = 0x0000_0000;
pub const WAIT_ABANDONED: u32 = 0x0000_0080;
pub const WAIT_ABANDONED_0: u32 = 0x0000_0080;
pub const WAIT_IO_COMPLETION: u32 = 0x0000_00C0;
pub const WAIT_TIMEOUT: u32 = 0x0000_0102;
pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;

pub const CURRENT_PROCESS_HANDLE: HANDLE = (-1isize) as HANDLE;

pub const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;

const INFINITE: u32 = u32::MAX;

static SHADOW: LazyLock<Mutex<HashMap<usize, Arc<Event>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn shadow() -> std::sync::MutexGuard<'static, HashMap<usize, Arc<Event>>> {
    SHADOW.lock().unwrap_or_else(|e| e.into_inner())
}

/// # Safety
/// `attributes` is null or a valid security attributes pointer; `name` is null or a NUL-terminated
/// UTF-16 string.
pub unsafe extern "win64" fn CreateEventW(
    attributes: *const c_void,
    manual: BOOL,
    initial: BOOL,
    name: *const u16,
) -> HANDLE {
    // SAFETY: the caller passes Win32 arguments unchanged.
    let handle = unsafe {
        windows_sys::Win32::System::Threading::CreateEventW(
            attributes.cast(),
            manual,
            initial,
            name,
        )
    };
    if handle.is_null() {
        return handle;
    }
    let event = Arc::new(Event::new(manual != 0, initial != 0));
    shadow().insert(handle as usize, event);
    handle
}

pub extern "win64" fn SetEvent(handle: HANDLE) -> BOOL {
    if handle.is_null() {
        return FALSE;
    }
    if let Some(event) = shadow().get(&(handle as usize)) {
        event.set();
    }
    // SAFETY: forwarding a live handle to the OS.
    unsafe { windows_sys::Win32::System::Threading::SetEvent(handle) }
}

pub extern "win64" fn ResetEvent(handle: HANDLE) -> BOOL {
    if handle.is_null() {
        return FALSE;
    }
    if let Some(event) = shadow().get(&(handle as usize)) {
        event.reset();
    }
    // SAFETY: forwarding a live handle to the OS.
    unsafe { windows_sys::Win32::System::Threading::ResetEvent(handle) }
}

pub extern "win64" fn CloseHandle(handle: HANDLE) -> BOOL {
    if handle.is_null() {
        return FALSE;
    }
    shadow().remove(&(handle as usize));
    // SAFETY: closing a handle the caller owns.
    unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) }
}

pub unsafe extern "win64" fn WaitForSingleObject(handle: HANDLE, millis: u32) -> u32 {
    if handle.is_null() {
        return WAIT_FAILED;
    }
    let event = shadow().get(&(handle as usize)).cloned();
    if let Some(event) = event {
        let timeout = (millis != INFINITE).then(|| Duration::from_millis(u64::from(millis)));
        return if event.wait(timeout) { WAIT_OBJECT_0 } else { WAIT_TIMEOUT };
    }
    // SAFETY: a handle the OS owns (thread, process, waitable timer, ...).
    unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(handle, millis) }
}

/// # Safety
/// As Win32 `DuplicateHandle`: the process handles name real processes and the pointers are valid.
pub unsafe extern "win64" fn DuplicateHandle(
    source_process: HANDLE,
    source: HANDLE,
    target_process: HANDLE,
    target: *mut HANDLE,
    access: u32,
    inherit: BOOL,
    options: u32,
) -> BOOL {
    // SAFETY: forwarding the caller's Win32 arguments.
    let ok = unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            source_process,
            source,
            target_process,
            target,
            access,
            inherit,
            options,
        )
    };
    if ok != 0 && !target.is_null() {
        let copy = shadow().get(&(source as usize)).cloned();
        if let Some(event) = copy {
            // SAFETY: checked non-null above; DuplicateHandle wrote the new handle.
            let duplicated = unsafe { *target };
            shadow().insert(duplicated as usize, event);
        }
    }
    ok
}

/// The shadow event behind a handle created by [`CreateEventW`], for GPU fence waits.
pub fn resolve_event(handle: HANDLE) -> Option<Arc<Event>> {
    if handle.is_null() {
        return None;
    }
    shadow().get(&(handle as usize)).cloned()
}
