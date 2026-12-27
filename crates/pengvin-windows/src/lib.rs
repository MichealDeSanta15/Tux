#![warn(clippy::undocumented_unsafe_blocks)]

//! Windows host layer: the `pengvin-linux` API, implemented over Win32.
//!
//! The library is named `pengvin_linux` so every `use pengvin_linux::...` in the runtime keeps
//! resolving when the crates depend on `pengvin-windows` on `cfg(windows)`.

pub mod clock;
pub mod cpu;
pub mod crash;
pub mod drm;
pub mod fault;
pub mod futex;
pub mod host_fetch;
pub mod host_sockets;
pub mod input;
pub mod mem;
pub mod net;
pub mod priority;
pub mod programs;
pub mod region;
pub mod sys;
pub mod thread;
pub mod title;
pub mod title_wait;
pub mod wait;
pub mod watchpoint;
pub mod work_pool;

/// Win32 helpers shared by the modules.
pub(crate) mod win {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadId};
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    pub fn page_size() -> usize {
        static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *PAGE.get_or_init(|| {
            let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
            // SAFETY: `info` is a valid out-pointer.
            unsafe { GetSystemInfo(&mut info) };
            (info.dwPageSize as usize).max(4096)
        })
    }

    pub fn granularity() -> usize {
        static G: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *G.get_or_init(|| {
            let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
            // SAFETY: `info` is a valid out-pointer.
            unsafe { GetSystemInfo(&mut info) };
            (info.dwAllocationGranularity as usize).max(page_size())
        })
    }

    pub fn process() -> HANDLE {
        // SAFETY: no arguments; the pseudo handle needs no closing.
        unsafe { GetCurrentProcess() }
    }

    pub fn current_tid() -> u32 {
        // SAFETY: no arguments.
        unsafe { GetCurrentThreadId() }
    }

    pub fn null_mut() -> *mut c_void {
        std::ptr::null_mut()
    }
}

