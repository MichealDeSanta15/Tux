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

// ---------------------------------------------------------------------------
// Win32 thread API surface used by the HLE modules
// ---------------------------------------------------------------------------

pub use windows_sys::Win32::System::SystemInformation::GROUP_AFFINITY;

pub type HANDLE = *mut core::ffi::c_void;
pub const CURRENT_THREAD_HANDLE: HANDLE = (-2isize) as HANDLE;

pub fn GetCurrentProcess() -> HANDLE {
    (-1isize) as HANDLE
}

pub fn GetCurrentThread() -> HANDLE {
    CURRENT_THREAD_HANDLE
}

/// Sets a thread's priority; callers pass a live thread handle (or the pseudo current-thread
/// handle).
pub extern "win64" fn SetThreadPriority(hThread: HANDLE, nPriority: i32) -> i32 {
    // SAFETY: forwarding to the OS thread API.
    unsafe { windows_sys::Win32::System::Threading::SetThreadPriority(hThread, nPriority) }
}

/// # Safety
/// `hThread` is a live thread handle and `out` is writable.
pub unsafe extern "win64" fn GetThreadGroupAffinity(hThread: HANDLE, out: *mut GROUP_AFFINITY) -> i32 {
    // SAFETY: forwarding to the OS thread API.
    unsafe { windows_sys::Win32::System::Threading::GetThreadGroupAffinity(hThread, out) }
}

/// The host thread ID behind a Win32 thread handle; 0 for the pseudo current-thread handle.
pub fn linux_tid(thread: HANDLE) -> Option<i32> {
    if thread == CURRENT_THREAD_HANDLE {
        return Some(0);
    }
    if thread.is_null() {
        return None;
    }
    // SAFETY: queries a handle the caller passed; 0 on failure.
    let tid = unsafe { windows_sys::Win32::System::Threading::GetThreadId(thread) };
    (tid != 0).then_some(tid as i32)
}

/// The Win32 start address of a thread (and 0 for its parameter, which the OS does not expose).
pub fn start_of(thread: HANDLE) -> Option<(usize, usize)> {
    if thread.is_null() {
        return None;
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationThread(
            thread: HANDLE,
            class: u32,
            info: *mut core::ffi::c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
    }
    /// `ThreadQuerySetWin32StartAddress`
    const CLASS: u32 = 9;
    let mut start = 0usize;
    // SAFETY: the class writes one pointer-sized start address.
    let status = unsafe {
        NtQueryInformationThread(
            thread,
            CLASS,
            (&raw mut start).cast(),
            std::mem::size_of::<usize>() as u32,
            std::ptr::null_mut(),
        )
    };
    (status >= 0 && start != 0).then_some((start, 0))
}

/// # Safety
/// As Win32 `CreateThread`: `start` is a valid Win64 entry point accepting `param`.
/// Hooks registered by the loader around every thread created through [`CreateThread`]: `begin`
/// runs on the new thread before the title's start routine (its boxed value is kept alive until
/// after `end`), `end` runs after it. Used to give title threads their TLS view and TLS callbacks.
pub type ThreadBegin = fn() -> Box<dyn std::any::Any>;
static THREAD_BEGIN: AtomicUsize = AtomicUsize::new(0);
static THREAD_END: AtomicUsize = AtomicUsize::new(0);

pub fn set_thread_hooks(begin: ThreadBegin, end: fn()) {
    THREAD_END.store(end as usize, Ordering::Release);
    THREAD_BEGIN.store(begin as usize, Ordering::Release);
}

struct ThreadStart {
    start: unsafe extern "win64" fn(*mut core::ffi::c_void) -> u32,
    param: *mut core::ffi::c_void,
}

unsafe extern "system" fn thread_trampoline(param: *mut core::ffi::c_void) -> u32 {
    // SAFETY: `param` is the boxed `ThreadStart` handed to CreateThread below.
    let data = unsafe { Box::from_raw(param as *mut ThreadStart) };
    let begin = THREAD_BEGIN.load(Ordering::Acquire);
    let end = THREAD_END.load(Ordering::Acquire);
    let guard = if begin != 0 {
        // SAFETY: registered by `set_thread_hooks` with this signature.
        let begin: ThreadBegin = unsafe { std::mem::transmute(begin) };
        Some(begin())
    } else {
        None
    };
    // SAFETY: the title's start routine, called with its own parameter as CreateThread would.
    let code = match run_catching_exit(|| unsafe { (data.start)(data.param) }) {
        Ok(code) => code,
        Err(code) => code,
    };
    if end != 0 {
        // SAFETY: registered by `set_thread_hooks` with this signature.
        let end: fn() = unsafe { std::mem::transmute(end) };
        end();
    }
    drop(guard);
    code
}

pub unsafe extern "win64" fn CreateThread(
    attributes: *const core::ffi::c_void,
    stack_size: usize,
    start: Option<unsafe extern "win64" fn(*mut core::ffi::c_void) -> u32>,
    param: *mut core::ffi::c_void,
    flags: u32,
    thread_id: *mut u32,
) -> HANDLE {
    let Some(start) = start else {
        return std::ptr::null_mut();
    };
    let trampoline: windows_sys::Win32::System::Threading::LPTHREAD_START_ROUTINE = Some(thread_trampoline);
    if THREAD_BEGIN.load(Ordering::Acquire) == 0 {
        // No hooks: forward the caller's start routine as it is.
        let start: windows_sys::Win32::System::Threading::LPTHREAD_START_ROUTINE = Some(unsafe {
            std::mem::transmute::<unsafe extern "win64" fn(*mut core::ffi::c_void) -> u32, unsafe extern "system" fn(*mut core::ffi::c_void) -> u32>(start)
        });
        // SAFETY: forwarding the caller's Win32 arguments.
        return unsafe {
            windows_sys::Win32::System::Threading::CreateThread(
                attributes.cast(),
                stack_size,
                start,
                param,
                flags,
                thread_id,
            )
        };
    }
    let data = Box::into_raw(Box::new(ThreadStart { start, param }));
    // SAFETY: forwarding the caller's Win32 arguments; the trampoline takes the boxed start.
    let handle = unsafe {
        windows_sys::Win32::System::Threading::CreateThread(
            attributes.cast(),
            stack_size,
            trampoline,
            data.cast(),
            flags,
            thread_id,
        )
    };
    if handle.is_null() {
        // SAFETY: the thread never started, so nothing else holds the box.
        drop(unsafe { Box::from_raw(data) });
    }
    handle
}

/// Frame saved by [`run_catching_exit`] so a thread can jump out of `ExitThread` back to its
/// nearest Rust boundary.
#[repr(C, align(16))]
struct ExitFrame {
    gpr: [u64; 8],
    rsp: u64,
    rip: u64,
    xmm: [u128; 10],
}

const _: () = {
    assert!(std::mem::offset_of!(ExitFrame, rsp) == 0x40);
    assert!(std::mem::offset_of!(ExitFrame, rip) == 0x48);
    assert!(std::mem::offset_of!(ExitFrame, xmm) == 0x50);
};

thread_local! {
    static EXIT_FRAME: Cell<*mut ExitFrame> = const { Cell::new(std::ptr::null_mut()) };
}

core::arch::global_asm!(
    ".text",
    ".p2align 4",
    ".globl pengvin_win32_thread_enter",
    "pengvin_win32_thread_enter:",
    // rcx = start_fn, rdx = param, r8 = frame
    "push rbp",
    "push rbx",
    "push rdi",
    "push rsi",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "sub rsp, 40",
    "mov [r8 + 0x00], rbx",
    "mov [r8 + 0x08], rbp",
    "mov [r8 + 0x10], rdi",
    "mov [r8 + 0x18], rsi",
    "mov [r8 + 0x20], r12",
    "mov [r8 + 0x28], r13",
    "mov [r8 + 0x30], r14",
    "mov [r8 + 0x38], r15",
    "lea r9, [rsp + 104]",
    "mov rax, [r9]",
    "mov [r8 + 0x48], rax",
    "add r9, 8",
    "mov [r8 + 0x40], r9",
    "movdqu [r8 + 0x50], xmm6",
    "movdqu [r8 + 0x60], xmm7",
    "movdqu [r8 + 0x70], xmm8",
    "movdqu [r8 + 0x80], xmm9",
    "movdqu [r8 + 0x90], xmm10",
    "movdqu [r8 + 0xa0], xmm11",
    "movdqu [r8 + 0xb0], xmm12",
    "movdqu [r8 + 0xc0], xmm13",
    "movdqu [r8 + 0xd0], xmm14",
    "movdqu [r8 + 0xe0], xmm15",
    "mov rax, rcx",
    "mov rcx, rdx",
    "call rax",
    "add rsp, 40",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rsi",
    "pop rdi",
    "pop rbx",
    "pop rbp",
    "ret",

    ".p2align 4",
    ".globl pengvin_win32_thread_exit",
    "pengvin_win32_thread_exit:",
    // rcx = frame, edx = exit_code
    "mov eax, edx",
    "movdqu xmm6, [rcx + 0x50]",
    "movdqu xmm7, [rcx + 0x60]",
    "movdqu xmm8, [rcx + 0x70]",
    "movdqu xmm9, [rcx + 0x80]",
    "movdqu xmm10, [rcx + 0x90]",
    "movdqu xmm11, [rcx + 0xa0]",
    "movdqu xmm12, [rcx + 0xb0]",
    "movdqu xmm13, [rcx + 0xc0]",
    "movdqu xmm14, [rcx + 0xd0]",
    "movdqu xmm15, [rcx + 0xe0]",
    "mov rbx, [rcx + 0x00]",
    "mov rbp, [rcx + 0x08]",
    "mov rdi, [rcx + 0x10]",
    "mov rsi, [rcx + 0x18]",
    "mov r12, [rcx + 0x20]",
    "mov r13, [rcx + 0x28]",
    "mov r14, [rcx + 0x30]",
    "mov r15, [rcx + 0x38]",
    "mov rsp, [rcx + 0x40]",
    "jmp qword ptr [rcx + 0x48]",
);

unsafe extern "C" {
    fn pengvin_win32_thread_enter(
        start_fn: unsafe extern "win64" fn(*mut core::ffi::c_void) -> u32,
        param: *mut core::ffi::c_void,
        frame: *mut ExitFrame,
    ) -> u32;
    fn pengvin_win32_thread_exit(frame: *const ExitFrame, exit_code: u32) -> !;
}

#[inline(never)]
unsafe fn run_start_catching_exit(
    start_fn: unsafe extern "win64" fn(*mut core::ffi::c_void) -> u32,
    param: *mut core::ffi::c_void,
) -> u32 {
    let mut frame = ExitFrame {
        gpr: [0; 8],
        rsp: 0,
        rip: 0,
        xmm: [0; 10],
    };
    let outer = EXIT_FRAME.with(|slot| slot.replace(&raw mut frame));
    // SAFETY: `frame` lives on this stack frame for the whole trampoline call.
    let code = unsafe { pengvin_win32_thread_enter(start_fn, param, &raw mut frame) };
    EXIT_FRAME.with(|slot| slot.set(outer));
    code
}

/// Ends the calling thread's current Rust call with `code`: `run_catching_exit` on this thread
/// returns `Err(code)`; without one the thread exits through the OS.
pub extern "win64" fn ExitThread(code: u32) -> ! {
    let frame = EXIT_FRAME.with(Cell::get);
    if frame.is_null() {
        // SAFETY: no Rust catcher on this thread: exit the native thread.
        unsafe { windows_sys::Win32::System::Threading::ExitThread(code) }
    }
    // SAFETY: `frame` is the live catcher frame for this thread.
    unsafe { pengvin_win32_thread_exit(frame, code) }
}

/// Called when a title thread's entry returned through an emulated `ExitThread`; native Windows
/// threads end on their own.
pub fn retire_current_thread(_code: u32) {}

/// Runs `f`, catching [`ExitThread`] with the exit code the thread asked for.
pub fn run_catching_exit<F, T>(f: F) -> Result<T, u32>
where
    F: FnOnce() -> T,
{
    struct Call<F, T> {
        f: Option<F>,
        returned: Option<std::thread::Result<T>>,
    }
    unsafe extern "win64" fn run<F: FnOnce() -> T, T>(param: *mut core::ffi::c_void) -> u32 {
        // SAFETY: `param` is the `Call<F, T>` below, alive for the whole trampoline call.
        let call = unsafe { &mut *param.cast::<Call<F, T>>() };
        if let Some(f) = call.f.take() {
            call.returned = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
        }
        0
    }
    let mut call = Call { f: Some(f), returned: None };
    // SAFETY: `call` outlives the trampoline call.
    let code = unsafe { run_start_catching_exit(run::<F, T>, (&raw mut call).cast()) };
    match call.returned {
        Some(Ok(value)) => Ok(value),
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        None => Err(code),
    }
}
