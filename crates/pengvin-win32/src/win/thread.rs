//! Thread helpers for host-side callers. On Windows the title's threads are native threads with
//! real TEBs, so spawning needs no emulation; only the API shape is kept.

use std::cell::Cell;
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;

use pengvin_linux::thread::Class;

thread_local! {
    static LAST_ERROR: Cell<u32> = const { Cell::new(0) };
}

const STACK_RESERVE_GRANULARITY: usize = 64 << 10;
const UNSET_DEFAULT_STACK_RESERVE: usize = 2 * 1024 * 1024;
static DEFAULT_STACK_RESERVE: AtomicUsize = AtomicUsize::new(0);

/// Records the stack reserve the title executable asks for (its PE optional-header
/// `SizeOfStackReserve`); new title threads reserve that much.
pub fn set_default_stack_reserve(bytes: usize) {
    let rounded = bytes
        .checked_next_multiple_of(STACK_RESERVE_GRANULARITY)
        .unwrap_or(usize::MAX & !(STACK_RESERVE_GRANULARITY - 1));
    DEFAULT_STACK_RESERVE.store(rounded, Ordering::Release);
}

pub fn default_stack_reserve() -> usize {
    match DEFAULT_STACK_RESERVE.load(Ordering::Acquire) {
        0 => UNSET_DEFAULT_STACK_RESERVE,
        n => n,
    }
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

// ---------------------------------------------------------------------------
// Patches written while every other title thread is stopped
// ---------------------------------------------------------------------------

/// One patch, lent for the call.
#[derive(Clone, Copy, Debug)]
pub struct Patch<'a> {
    pub at: usize,
    /// What the site must hold, as long as `bytes`.
    pub expected: Option<&'a [u8]>,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No patches, an empty or wrapping one, an expected of another length, or a page not mapped.
    Invalid,
    /// An expected differs from what its site holds; nothing was written.
    Mismatch,
    /// A thread was inside a patch at every stop, or the threads did not stop in time.
    Busy,
    /// A page refused write access; nothing was written.
    Failed,
}

struct Site<'a> {
    window: std::ops::Range<usize>,
    expected: Option<&'a [u8]>,
    bytes: &'a [u8],
}

enum Step {
    Retry,
    Done(Result<Vec<Vec<u8>>, Refused>),
}

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;

/// Writes every patch, in order, with every other title thread suspended, and gives back what
/// each site held. While a suspended thread is inside a patch's bytes the threads go on, the
/// caller yields and stops them again: `attempts` stops in all, at least one. Pages keep their
/// protection.
///
/// # Safety
/// Every patch is code or data the caller may rewrite: what the title finds there afterwards is
/// what it runs.
pub unsafe fn patch_paused(patches: &[Patch<'_>], attempts: u32) -> Result<Vec<Vec<u8>>, Refused> {
    use pengvin_linux::mem;

    const PAGE: usize = 4096;
    if patches.is_empty() {
        return Err(Refused::Invalid);
    }
    let mut sites = Vec::with_capacity(patches.len());
    for patch in patches {
        let len = patch.bytes.len();
        let window = patch.at..patch.at.checked_add(len).ok_or(Refused::Invalid)?;
        if len == 0
            || patch.at == 0
            || window.end.checked_next_multiple_of(PAGE).is_none()
            || patch.expected.is_some_and(|expected| expected.len() != len)
        {
            return Err(Refused::Invalid);
        }
        sites.push(Site { window, expected: patch.expected, bytes: patch.bytes });
    }
    // The whole pages under the sites, overlapping ones merged.
    let mut pages: Vec<std::ops::Range<usize>> = sites
        .iter()
        .map(|site| site.window.start & !(PAGE - 1)..site.window.end.next_multiple_of(PAGE))
        .collect();
    pages.sort_by_key(|range| range.start);
    let mut merged: Vec<std::ops::Range<usize>> = Vec::with_capacity(pages.len());
    for range in pages {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }

    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let me = pengvin_linux::thread::tid();
    for attempt in 0..attempts.max(1) {
        if attempt > 0 {
            std::thread::yield_now();
        }
        // Held so no protection changes through the table between the look and the write.
        let step = mem::with_table_held(|| {
            // SAFETY: the caller's contract; every other title thread is suspended inside.
            unsafe { patch_once(&sites, &merged, me) }
        });
        match step {
            Step::Retry => continue,
            Step::Done(result) => return result,
        }
    }
    Err(Refused::Busy)
}

struct Suspended {
    handle: *mut core::ffi::c_void,
}

impl Drop for Suspended {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::ResumeThread;
        // SAFETY: the handle came from OpenThread and the thread was suspended once.
        unsafe {
            ResumeThread(self.handle);
            CloseHandle(self.handle);
        }
    }
}

/// With the table held: suspends every other title thread, checks that none is inside a patch,
/// rewrites the sites, restores the pages and resumes the threads.
///
/// # Safety
/// The sites are the caller's to rewrite.
unsafe fn patch_once(sites: &[Site<'_>], pages: &[std::ops::Range<usize>], me: u32) -> Step {
    use pengvin_linux::mem::{self, kernel_protections, reprotect};
    use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, GetThreadContext};
    use windows_sys::Win32::System::Threading::{
        OpenThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_SUSPEND_RESUME,
    };

    /// `CONTEXT_AMD64 | CONTEXT_CONTROL`: the integer registers including RIP and RSP.
    const CONTEXT_CONTROL: u32 = 0x0010_0001;

    let mut parts = Vec::new();
    for range in pages {
        match kernel_protections(range) {
            Ok(found) => parts.extend(found),
            Err(_) => return Step::Done(Err(Refused::Invalid)),
        }
    }
    let writable: Vec<(std::ops::Range<usize>, i32)> = parts
        .iter()
        .map(|(range, prot)| (range.clone(), prot | PROT_READ | PROT_WRITE))
        .collect();
    let tids: Vec<u32> = pengvin_linux::thread::live()
        .filter(|info| info.tid != me && info.class.runs_title())
        .map(|info| info.tid)
        .collect();

    pengvin_linux::thread::hold_title_starts();
    struct Release;
    impl Drop for Release {
        fn drop(&mut self) {
            pengvin_linux::thread::release_title_starts();
        }
    }
    let _release = Release;

    let mut stopped: Vec<Suspended> = Vec::with_capacity(tids.len());
    let mut inside = false;
    for tid in tids {
        // SAFETY: OpenThread returns a new handle or null for a dead/unknown thread id.
        let handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, 0, tid) };
        if handle.is_null() {
            continue;
        }
        // SAFETY: the handle names a live thread and grants THREAD_SUSPEND_RESUME.
        if unsafe { SuspendThread(handle) } == u32::MAX {
            // SAFETY: the handle is ours.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
            continue;
        }
        stopped.push(Suspended { handle });
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = CONTEXT_CONTROL;
        // SAFETY: `ctx` is a valid writable CONTEXT and the handle grants THREAD_GET_CONTEXT.
        if unsafe { GetThreadContext(handle, &mut ctx) } != 0 {
            let rip = ctx.Rip as usize;
            if sites.iter().any(|site| site.window.contains(&rip)) {
                inside = true;
                break;
            }
        }
    }
    if inside {
        drop(stopped);
        return Step::Retry;
    }

    // Open the pages writable; on failure put back the ones already opened.
    let restore = |count: usize| {
        for (range, prot) in &parts[..count] {
            let one = [(range.clone(), *prot)];
            let _ = reprotect(&one);
        }
    };
    let mut failed = false;
    for (i, (range, prot)) in writable.iter().enumerate() {
        let one = [(range.clone(), *prot)];
        if reprotect(&one).is_err() {
            restore(i);
            failed = true;
            break;
        }
    }
    let outcome = if failed {
        Err(Refused::Failed)
    } else {
        let matched = sites.iter().all(|site| {
            site.expected.is_none_or(|expected| {
                // SAFETY: the site is mapped and readable (the caller's contract).
                let current = unsafe {
                    std::slice::from_raw_parts(site.window.start as *const u8, site.window.len())
                };
                current == expected
            })
        });
        let outcome = if matched {
            let mut previous = Vec::with_capacity(sites.len());
            for site in sites {
                // SAFETY: the site is mapped and writable now, nothing else runs over it.
                let current = unsafe {
                    std::slice::from_raw_parts_mut(site.window.start as *mut u8, site.window.len())
                };
                previous.push(current.to_vec());
                current.copy_from_slice(site.bytes);
            }
            Ok(previous)
        } else {
            Err(Refused::Mismatch)
        };
        restore(parts.len());
        outcome
    };
    drop(stopped);
    Step::Done(outcome)
}
