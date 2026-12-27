//! What the runtime asks of the operating system: ids, stacks, affinity, priorities, exit.

use std::ffi::{CStr, c_void};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
    VirtualQuery,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    FlushProcessWriteBuffers, GetCurrentProcess, GetCurrentThread, GetCurrentThreadStackLimits,
    GetProcessAffinityMask, GetThreadPriority, OpenThread, SetThreadAffinityMask,
    SetThreadPriority, THREAD_QUERY_INFORMATION, THREAD_SET_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_TEMPORARY, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS,
};

use crate::win;

/// The calling thread's Windows thread id. Async-signal-safe (no arguments, no failure).
pub fn tid() -> u32 {
    win::current_tid()
}

/// A full process-wide memory barrier: `FlushProcessWriteBuffers` is the documented one.
pub fn process_barrier() -> bool {
    // SAFETY: no arguments.
    unsafe { FlushProcessWriteBuffers() };
    true
}

pub fn page_size() -> usize {
    win::page_size()
}

pub fn uid() -> u32 {
    1000
}

pub fn euid() -> u32 {
    1000
}

pub fn egid() -> u32 {
    1000
}

/// Windows has no single kernel version number comparable to Linux's; none of the Linux
/// heuristics keyed on it apply.
pub fn kernel_version() -> Option<(u32, u32)> {
    None
}

/// A CPU mask as the Win32 group affinity holds it: bit `c % 64` of word `c / 64`.
pub type CpuMask = [u64; 16];

fn mask_of(bits: usize) -> CpuMask {
    let mut mask = [0u64; 16];
    mask[0] = bits as u64;
    mask
}

fn thread_handle(tid: i32, access: u32) -> io::Result<HANDLE> {
    if tid == 0 || tid as u32 == win::current_tid() {
        // SAFETY: no arguments; the pseudo handle must not be closed.
        return Ok(unsafe { GetCurrentThread() });
    }
    // SAFETY: OpenThread checks the id and returns a new handle or null.
    let handle = unsafe { OpenThread(access, 0, tid as u32) };
    if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(handle)
    }
}

fn with_thread<R>(tid: i32, access: u32, f: impl FnOnce(HANDLE) -> R) -> io::Result<R> {
    let handle = thread_handle(tid, access)?;
    let out = f(handle);
    if tid != 0 && tid as u32 != win::current_tid() {
        // SAFETY: the handle came from OpenThread and is ours.
        unsafe { CloseHandle(handle) };
    }
    Ok(out)
}

pub fn affinity(tid: i32) -> io::Result<CpuMask> {
    if tid == 0 || tid as u32 == win::current_tid() {
        let mut process = 0usize;
        let mut system = 0usize;
        // SAFETY: valid out-pointers.
        if unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system) } == 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(mask_of(process));
    }
    // Per-thread affinity of another thread: ask the process (the common case is a mask shared
    // by all threads of the process).
    let mut process = 0usize;
    let mut system = 0usize;
    // SAFETY: valid out-pointers.
    if unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mask_of(process))
}

pub fn set_affinity(tid: i32, mask: &CpuMask) -> io::Result<()> {
    let bits = mask[0] as usize;
    if bits == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    with_thread(tid, THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION, |handle| {
        // SAFETY: `handle` is a live thread handle; the mask is a processor mask.
        if unsafe { SetThreadAffinityMask(handle, bits) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    })?
}

/// Linux nice values and Windows thread priorities are mapped onto each other: the runtime's
/// callers speak nice.
fn nice_of(priority: i32) -> i32 {
    match priority {
        15 => -20,
        2 => -10,
        1 => -5,
        0 => 0,
        -1 => 5,
        -2 => 10,
        -15 => 19,
        other if other > 0 => -20,
        other => {
            if other < -2 { 19 } else { 15 }
        }
    }
}

fn priority_of(nice: i32) -> i32 {
    if nice <= -15 {
        15
    } else if nice <= -8 {
        2
    } else if nice < 0 {
        1
    } else if nice == 0 {
        0
    } else if nice <= 5 {
        -1
    } else if nice <= 10 {
        -2
    } else {
        -15
    }
}

pub fn priority(tid: u32) -> io::Result<i32> {
    with_thread(tid as i32, THREAD_QUERY_INFORMATION, |handle| {
        // SAFETY: live thread handle.
        let p = unsafe { GetThreadPriority(handle) };
        if p == 0x7fff_ffff {
            // THREAD_PRIORITY_ERROR_RETURN
            Err(io::Error::last_os_error())
        } else {
            Ok(nice_of(p))
        }
    })?
}

pub fn set_priority(tid: u32, nice: i32) -> io::Result<()> {
    let target = priority_of(nice);
    with_thread(tid as i32, THREAD_SET_INFORMATION, |handle| {
        // SAFETY: live thread handle.
        if unsafe { SetThreadPriority(handle, target) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    })?
}

/// Linux `RLIMIT_*`; kept for API compatibility. Windows has no equivalent.
pub fn rlimit(_resource: u32) -> io::Result<(u64, u64)> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

pub fn timer_slack() -> io::Result<u64> {
    Ok(0)
}

pub fn set_timer_slack(_ns: u64) -> io::Result<()> {
    Ok(())
}

/// Linux CFS slice tuning; Windows' scheduler has no equivalent knob.
pub fn set_fair_slice(_tid: u32, _slice_ns: u64) -> io::Result<()> {
    Ok(())
}

pub fn set_idle_policy(tid: u32) -> io::Result<()> {
    let target = -15; // THREAD_PRIORITY_IDLE
    with_thread(tid as i32, THREAD_SET_INFORMATION, |handle| {
        // SAFETY: live thread handle.
        if unsafe { SetThreadPriority(handle, target) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    })?
}

/// Names the calling thread through `SetThreadDescription`.
pub fn set_thread_name(name: &CStr) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::SetThreadDescription;
    let bytes = name.to_bytes();
    let text: Vec<u16> = String::from_utf8_lossy(bytes).encode_utf16().collect();
    let mut wide: Vec<u16> = text;
    wide.push(0);
    // SAFETY: `wide` is NUL-terminated and lives across the call; pseudo handle is valid.
    let hr = unsafe { SetThreadDescription(GetCurrentThread(), wide.as_ptr()) };
    if hr < 0 {
        Err(io::Error::other(format!("SetThreadDescription failed: {hr:#x}")))
    } else {
        Ok(())
    }
}

pub fn unshare_user_net() -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

pub fn succeeds_in_child(_attempt: impl FnOnce() -> bool) -> io::Result<bool> {
    Ok(false)
}

pub fn refuse_ip_sockets() -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

pub fn ip_sockets_refused() -> bool {
    false
}

pub fn stack() -> io::Result<Range<usize>> {
    let mut low = 0usize;
    let mut high = 0usize;
    // SAFETY: valid out-pointers.
    unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
    if low == 0 || high <= low {
        return Err(io::Error::from(io::ErrorKind::NotFound));
    }
    Ok(low..high)
}

/// A pagefile-backed, growable, anonymous file. `flags` are Linux `MFD_*` bits, ignored here.
pub fn memfd(_name: &CStr, _flags: u32, bytes: usize) -> io::Result<File> {
    let mut attempt = 0u32;
    loop {
        let path = std::env::temp_dir().join(format!(
            "pengvin-memfd-{}-{}-{attempt}.tmp",
            std::process::id(),
            unique()
        ));
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated; the remaining arguments are plain flags.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_TEMPORARY,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            attempt += 1;
            if attempt > 8 {
                return Err(io::Error::last_os_error());
            }
            continue;
        }
        use std::os::windows::io::FromRawHandle;
        // SAFETY: `handle` is a fresh owned handle from CreateFileW.
        let file = unsafe { File::from_raw_handle(handle as _) };
        // Best effort: delete on close so the temp name does not linger.
        let _ = std::fs::remove_file(&path);
        file.set_len(bytes as u64)?;
        return Ok(file);
    }
}

fn unique() -> u64 {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    static BASE: OnceLock<u64> = OnceLock::new();
    let base = *BASE.get_or_init(|| {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
    });
    base.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed) as u64)
}

use std::os::windows::ffi::OsStrExt;

/// Copies our own memory at `at` into `into` through the kernel, which refuses what is not
/// mapped readable instead of faulting. Says how many bytes it copied.
pub fn read_own(at: usize, into: &mut [u8]) -> io::Result<usize> {
    if into.is_empty() {
        return Ok(0);
    }
    let mut read = 0usize;
    // SAFETY: the kernel writes at most `into.len()` bytes into the borrowed `into`; `at` is only
    // read by the kernel, which fails with an error rather than faulting.
    let ok = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            at as *const c_void,
            into.as_mut_ptr().cast(),
            into.len(),
            &mut read,
        )
    };
    if ok == 0 {
        if read > 0 {
            return Ok(read);
        }
        return Err(io::Error::last_os_error());
    }
    Ok(read)
}

pub fn write_profile() {}

static EXIT_FLUSH: AtomicUsize = AtomicUsize::new(0);

/// Registers a callback that drains buffered logs before [`exit_now`], [`abort_now`] and
/// [`std::process::exit`] (via an atexit handler).
pub fn register_exit_flush(f: fn()) {
    EXIT_FLUSH.store(f as usize, Ordering::Release);
    install_atexit();
}

/// Ensures the exit flush handler is installed for `std::process::exit` / C `exit()`.
pub(crate) fn ensure_exit_flush() {
    install_atexit();
}

/// Registers `callback` with the C runtime's `atexit`; true when registered.
pub fn atexit(callback: extern "C" fn()) -> bool {
    // SAFETY: a plain `extern "C" fn()` with 'static lifetime.
    unsafe { libc_atexit(callback) == 0 }
}

extern "C" fn atexit_flush() {
    flush_before_exit();
}

fn install_atexit() {
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if !INSTALLED.swap(true, Ordering::AcqRel) {
        // SAFETY: `atexit_flush` is a plain `extern "C" fn()` with 'static lifetime.
        unsafe { libc_atexit(atexit_flush) };
    }
}

unsafe extern "C" {
    #[link_name = "atexit"]
    fn libc_atexit(f: extern "C" fn()) -> i32;
}

/// Stops any active rumble and runs the registered pre-exit flush callback, if any.
pub fn flush_before_exit() {
    let ptr = EXIT_FLUSH.load(Ordering::Acquire);
    if ptr != 0 {
        // SAFETY: `ptr` was stored from a valid `fn()` by [`register_exit_flush`].
        let f: fn() = unsafe { std::mem::transmute(ptr) };
        f();
    }
}

/// Ends the process now with `code`, after flushing.
pub fn exit_now(code: i32) -> ! {
    flush_before_exit();
    write_profile();
    std::process::exit(code)
}

/// Flushes, then aborts the process.
pub fn abort_now() -> ! {
    flush_before_exit();
    std::process::abort()
}

pub fn interface_flags(_socket: (), _name: &str) -> io::Result<i32> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

pub fn set_interface_flags(_socket: (), _name: &str, _flags: i32) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// The machine's physical memory status: `(total, available)` bytes.
pub(crate) fn memory_status() -> (usize, usize) {
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: `status` has its length filled and is a valid out-pointer.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        (0, 0)
    } else {
        (status.ullTotalPhys as usize, status.ullAvailPhys as usize)
    }
}

/// `VirtualQuery` wrapper: the page protection of the page holding `at`.
#[allow(dead_code)]
pub(crate) fn protection_at(at: usize) -> Option<(Range<usize>, u32, u32)> {
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer and size.
    let got = unsafe {
        VirtualQuery(
            at as *const c_void,
            &mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if got == 0 {
        return None;
    }
    let start = info.BaseAddress as usize;
    Some((start..start + info.RegionSize, info.State, info.Protect))
}

#[allow(dead_code)]
pub(crate) fn protection_bits(protect: u32) -> (bool, bool, bool) {
    let base = protect & 0xff;
    let readable = matches!(
        base,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    );
    let writable = matches!(base, PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
    let executable = matches!(base, PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
    let _ = (PAGE_NOACCESS, PAGE_EXECUTE, MEM_COMMIT, INVALID_HANDLE_VALUE);
    (readable, writable, executable)
}

/// i32 "descriptor" table: Windows code that must keep the `RawFd` API exchanges handles through
/// this table. Values are above the CRT's low descriptors to avoid collisions.
pub mod desc {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        /// An opaque handle.
        Other,
        /// A file handle.
        File,
        /// A section (file mapping) handle.
        Section,
    }

    static NEXT: AtomicI32 = AtomicI32::new(0x4000_0000);
    static TABLE: Mutex<Vec<(i32, usize, bool, Kind)>> = Mutex::new(Vec::new());

    fn add_kind(handle: HANDLE, owns: bool, kind: Kind) -> i32 {
        let fd = NEXT.fetch_add(1, Ordering::Relaxed);
        TABLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((fd, handle as usize, owns, kind));
        fd
    }

    /// Registers `handle`; `owns` says the table closes it when [`close`] is called.
    pub fn add(handle: HANDLE, owns: bool) -> i32 {
        add_kind(handle, owns, Kind::Other)
    }

    pub fn add_file(handle: HANDLE, owns: bool) -> i32 {
        add_kind(handle, owns, Kind::File)
    }

    pub fn add_section(handle: HANDLE, owns: bool) -> i32 {
        add_kind(handle, owns, Kind::Section)
    }

    pub fn handle(fd: i32) -> Option<HANDLE> {
        TABLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(f, ..)| *f == fd)
            .map(|&(_, h, ..)| h as HANDLE)
    }

    pub fn kind_of(fd: i32) -> Option<Kind> {
        TABLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(f, ..)| *f == fd)
            .map(|(_, _, _, k)| *k)
    }

    pub fn close(fd: i32) {
        let entry = {
            let mut table = TABLE.lock().unwrap_or_else(|e| e.into_inner());
            let at = table.iter().position(|(f, ..)| *f == fd);
            at.map(|i| table.swap_remove(i))
        };
        if let Some((_, handle, owns, _)) = entry
            && owns
        {
            // SAFETY: the handle is ours and removed from the table.
            unsafe { CloseHandle(handle as HANDLE) };
        }
    }

    pub fn take(fd: i32) -> Option<HANDLE> {
        let mut table = TABLE.lock().unwrap_or_else(|e| e.into_inner());
        let at = table.iter().position(|(f, ..)| *f == fd)?;
        Some(table.swap_remove(at).1 as HANDLE)
    }
}



