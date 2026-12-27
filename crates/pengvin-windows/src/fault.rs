//! Fault routing on Windows: a vectored exception handler dispatches access violations and
//! illegal-instruction exceptions to the same ordered consumers the Linux signal router has,
//! and the guarded-copy routines catch faults in their own small assembly blocks.

use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use pengvin_probe::Mutex;
use windows_sys::Win32::Foundation::{
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_SINGLE_STEP, NTSTATUS, STATUS_BREAKPOINT,
    STATUS_GUARD_PAGE_VIOLATION, STATUS_ILLEGAL_INSTRUCTION, STATUS_IN_PAGE_ERROR,
    STATUS_INTEGER_DIVIDE_BY_ZERO, STATUS_PRIVILEGED_INSTRUCTION,
    STATUS_STACK_OVERFLOW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, CONTEXT, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
    EXCEPTION_POINTERS,
};

/// The Windows exception codes the router takes. Signal numbers in the Linux sense do not exist
/// here; callers pass these codes to [`register`].
pub const SIGNALS: [u32; 5] = [
    EXCEPTION_ACCESS_VIOLATION as u32,
    STATUS_ILLEGAL_INSTRUCTION as u32,
    STATUS_INTEGER_DIVIDE_BY_ZERO as u32,
    STATUS_PRIVILEGED_INSTRUCTION as u32,
    EXCEPTION_SINGLE_STEP as u32,
];

pub fn collect_signal() -> u32 {
    0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Order {
    Far = 0,
    Guarded = 1,
    Dirty = 2,
    Instructions = 3,
    Watches = 4,
    ModGuard = 5,
    Title = 6,
    Crash = 7,
}

const PLACES: usize = 8;

/// What the handler knows about one fault.
#[derive(Clone, Copy, Debug)]
pub struct FaultInfo {
    pub code: u32,
    /// The faulting address for access violations and in-page errors, 0 otherwise.
    pub address: usize,
    /// The instruction pointer where the fault was raised.
    pub at: usize,
    pub write: bool,
    pub execute: bool,
    pub params: [usize; 15],
}

/// The faulting thread's register state, as the handler saw it. A consumer changes it through
/// the setters; the handler resumes the thread with whatever it leaves.
pub struct FaultContext<'a> {
    ctx: &'a mut CONTEXT,
}

impl FaultContext<'_> {
    pub fn rip(&self) -> usize {
        self.ctx.Rip as usize
    }

    pub fn set_rip(&mut self, rip: usize) {
        self.ctx.Rip = rip as u64;
    }

    pub fn rsp(&self) -> usize {
        self.ctx.Rsp as usize
    }

    pub fn rbp(&self) -> usize {
        self.ctx.Rbp as usize
    }

    pub fn gpr(&self, index: usize) -> u64 {
        match index {
            0 => self.ctx.Rax,
            1 => self.ctx.Rcx,
            2 => self.ctx.Rdx,
            3 => self.ctx.Rbx,
            4 => self.ctx.Rsp,
            5 => self.ctx.Rbp,
            6 => self.ctx.Rsi,
            7 => self.ctx.Rdi,
            8 => self.ctx.R8,
            9 => self.ctx.R9,
            10 => self.ctx.R10,
            11 => self.ctx.R11,
            12 => self.ctx.R12,
            13 => self.ctx.R13,
            14 => self.ctx.R14,
            15 => self.ctx.R15,
            _ => 0,
        }
    }

    pub fn set_gpr(&mut self, index: usize, value: u64) {
        match index {
            0 => self.ctx.Rax = value,
            1 => self.ctx.Rcx = value,
            2 => self.ctx.Rdx = value,
            3 => self.ctx.Rbx = value,
            4 => self.ctx.Rsp = value,
            5 => self.ctx.Rbp = value,
            6 => self.ctx.Rsi = value,
            7 => self.ctx.Rdi = value,
            8 => self.ctx.R8 = value,
            9 => self.ctx.R9 = value,
            10 => self.ctx.R10 = value,
            11 => self.ctx.R11 = value,
            12 => self.ctx.R12 = value,
            13 => self.ctx.R13 = value,
            14 => self.ctx.R14 = value,
            15 => self.ctx.R15 = value,
            _ => {}
        }
    }

    pub fn raw(&mut self) -> &mut CONTEXT {
        self.ctx
    }

    /// Clears the direction flag in the resumed thread's RFLAGS (the platform ABI requires DF clear).
    pub fn clear_direction_flag(&mut self) {
        self.ctx.EFlags &= !0x0400;
    }
}

/// Runs in the exception handler: must not block, allocate or take a contended lock.
pub type Consumer = unsafe fn(code: u32, info: &FaultInfo, ctx: &mut FaultContext) -> bool;

static CONSUMERS: [AtomicUsize; PLACES] = [const { AtomicUsize::new(0) }; PLACES];
static REGISTERING: Mutex<()> = Mutex::new(());
static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();

pub fn register(place: Order, _signals: &[u32], consumer: Consumer) -> Result<(), String> {
    install()?;
    let _held = REGISTERING.lock().unwrap_or_else(|e| e.into_inner());
    let slot = &CONSUMERS[place as usize];
    let held = slot.load(Ordering::Acquire);
    if held != 0 {
        return if held == consumer as usize {
            Ok(())
        } else {
            Err(format!("the fault router's place {place:?} is taken"))
        };
    }
    slot.store(consumer as usize, Ordering::Release);
    Ok(())
}

pub fn install() -> Result<(), String> {
    INSTALLED.get_or_init(install_once).clone()
}

fn install_once() -> Result<(), String> {
    register_guarded_regions();
    // SAFETY: `on_fault` is a plain vectored exception handler with static lifetime; first = 1
    // puts it in front of any handler installed later.
    let handle = unsafe { AddVectoredExceptionHandler(1, Some(on_fault)) };
    if handle.is_null() {
        return Err("installing the vectored exception handler failed".into());
    }
    Ok(())
}

thread_local! {
    static RUNNING: Cell<usize> = const { Cell::new(0) };
}

unsafe extern "system" fn on_fault(pointers: *mut EXCEPTION_POINTERS) -> i32 {
    if pointers.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: the system passes a valid EXCEPTION_POINTERS for the duration of the call.
    let pointers = unsafe { &mut *pointers };
    if pointers.ExceptionRecord.is_null() || pointers.ContextRecord.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: both records are valid for the call.
    let record = unsafe { &*pointers.ExceptionRecord };
    // SAFETY: as above.
    let ctx = unsafe { &mut *pointers.ContextRecord };
    let code = record.ExceptionCode as u32;
    // `SetThreadName` raises this benign MSVC exception and catches it itself; leave it alone.
    if code == 0x406d_1388 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let mut info = FaultInfo {
        code,
        address: 0,
        at: ctx.Rip as usize,
        write: false,
        execute: false,
        params: record.ExceptionInformation,
    };
    match code {
        c if c == EXCEPTION_ACCESS_VIOLATION as u32 || c == STATUS_IN_PAGE_ERROR as u32 => {
            info.address = record.ExceptionInformation[1];
            match record.ExceptionInformation[0] {
                1 => info.write = true,
                8 => info.execute = true,
                _ => {}
            }
        }
        _ => {}
    }
    let running = RUNNING.with(Cell::get);
    let mut context = FaultContext { ctx };
    if running == 0 {
        for place in 0..PLACES {
            if offer_at(place, code, &info, &mut context) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // A fault inside a consumer: the guarded regions still take it (a consumer reading through
    // the guard), and instructions writing into a write-watched page may need Dirty first.
    if offer_at(Order::Far as usize, code, &info, &mut context) {
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if running == Order::Instructions as usize + 1 && offer_at(Order::Dirty as usize, code, &info, &mut context) {
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if offer_at(Order::Guarded as usize, code, &info, &mut context) {
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    EXCEPTION_CONTINUE_SEARCH
}

fn offer_at(place: usize, code: u32, info: &FaultInfo, ctx: &mut FaultContext) -> bool {
    let at = CONSUMERS[place].load(Ordering::Acquire);
    if at == 0 {
        return false;
    }
    // SAFETY: only `register` and `register_guarded_regions` store here, and only a `Consumer`.
    let consumer: Consumer = unsafe { std::mem::transmute::<usize, Consumer>(at) };
    let outer = RUNNING.with(|r| r.replace(place + 1));
    // SAFETY: the handler's contract, passed on.
    let took = unsafe { consumer(code, info, ctx) };
    RUNNING.with(|r| r.set(outer));
    took
}

/// The alternate stack is a Unix signal concept; Windows' exception dispatcher has its own stack.
pub const ALTERNATE_STACK: usize = 64 * 1024;

pub fn alternate_stack() -> Result<(), String> {
    Ok(())
}

#[derive(Clone, Copy)]
struct Region {
    start: usize,
    end: usize,
    exit: usize,
    caught: usize,
}

const REGIONS: usize = 128;

static REGION_TABLE: [[AtomicUsize; 4]; REGIONS] =
    [const { [const { AtomicUsize::new(0) }; 4] }; REGIONS];

pub fn guard(start: usize, end: usize, exit: usize) -> Result<(), String> {
    guard_region(start, end, exit, 0)
}

pub fn guard_counted(start: usize, end: usize, exit: usize, caught: &'static AtomicU32) -> Result<(), String> {
    guard_region(start, end, exit, caught.as_ptr() as usize)
}

fn guard_region(start: usize, end: usize, exit: usize, caught: usize) -> Result<(), String> {
    install()?;
    let _held = REGISTERING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(region) = regions().find(|r| r.start == start) {
        return if region.end == end && region.exit == exit {
            Ok(())
        } else {
            Err(format!("guarded region {start:#x} is held with another end or exit"))
        };
    }
    let Some(slot) = REGION_TABLE.iter().find(|slot| slot[0].load(Ordering::Acquire) == 0) else {
        return Err(format!("the fault router holds at most {REGIONS} guarded regions"));
    };
    slot[1].store(end, Ordering::Release);
    slot[2].store(exit, Ordering::Release);
    slot[3].store(caught, Ordering::Release);
    slot[0].store(start, Ordering::Release);
    Ok(())
}

fn regions() -> impl Iterator<Item = Region> {
    REGION_TABLE.iter().map_while(|slot| {
        let start = slot[0].load(Ordering::Acquire);
        (start != 0).then(|| Region {
            start,
            end: slot[1].load(Ordering::Acquire),
            exit: slot[2].load(Ordering::Acquire),
            caught: slot[3].load(Ordering::Acquire),
        })
    })
}

unsafe fn guarded(code: u32, info: &FaultInfo, ctx: &mut FaultContext) -> bool {
    if code != EXCEPTION_ACCESS_VIOLATION as u32 && code != STATUS_IN_PAGE_ERROR as u32 {
        return false;
    }
    let at = ctx.rip();
    match regions().find(|r| (r.start..r.end).contains(&at)) {
        Some(region) => {
            // A write fault inside the guarded write/swap: a watched page may need the dirty
            // consumer to open it first; if that takes the fault, execution retries.
            let writes = [
                pengvin_windows_guarded_write as *const () as usize
                    ..pengvin_windows_guarded_write_exit as *const () as usize,
                pengvin_windows_guarded_swap as *const () as usize
                    ..pengvin_windows_guarded_swap_exit as *const () as usize,
            ];
            if writes.iter().any(|write| write.contains(&at)) {
                let write_info = FaultInfo {
                    code,
                    address: info.address,
                    at,
                    write: true,
                    execute: false,
                    params: info.params,
                };
                if offer_at(Order::Dirty as usize, code, &write_info, ctx) {
                    return true;
                }
            }
            if region.caught != 0 {
                // SAFETY: the address was stored from a live AtomicU32 by `guard_counted`.
                unsafe { &*(region.caught as *const AtomicU32) }.fetch_add(1, Ordering::Relaxed);
            }
            ctx.set_rip(region.exit);
            true
        }
        None => false,
    }
}

core::arch::global_asm!(
    ".text",
    ".globl pengvin_windows_guarded_copy",
    "pengvin_windows_guarded_copy:",
    "mfence",
    "test r8, r8",
    "jz 3f",
    "2:",
    "movntdqa xmm0, xmmword ptr [rdx]",
    "movdqu xmmword ptr [rcx], xmm0",
    "add rdx, 16",
    "add rcx, 16",
    "dec r8",
    "jnz 2b",
    "3:",
    "mov eax, 1",
    "ret",
    ".globl pengvin_windows_guarded_slots32",
    "pengvin_windows_guarded_slots32:",
    "mfence",
    "mov r10d, dword ptr [r8]",
    "2:",
    "mov eax, dword ptr [r8]",
    "sub eax, r10d",
    "movntdqa xmm0, xmmword ptr [rdx + rax]",
    "movntdqa xmm1, xmmword ptr [rdx + rax + 16]",
    "movdqu xmmword ptr [rcx + rax], xmm0",
    "movdqu xmmword ptr [rcx + rax + 16], xmm1",
    "add r8, 4",
    "dec r9",
    "jnz 2b",
    "mov eax, 1",
    "ret",
    ".globl pengvin_windows_guarded_rows32",
    "pengvin_windows_guarded_rows32:",
    "mfence",
    "2:",
    "mov rax, qword ptr [rdx]",
    "movntdqa xmm0, xmmword ptr [rax]",
    "movntdqa xmm1, xmmword ptr [rax + 16]",
    "movdqu xmmword ptr [rcx], xmm0",
    "movdqu xmmword ptr [rcx + 16], xmm1",
    "add rdx, 8",
    "add rcx, 32",
    "dec r8",
    "jnz 2b",
    "mov eax, 1",
    "ret",
    ".globl pengvin_windows_guarded_exit",
    "pengvin_windows_guarded_exit:",
    "xor eax, eax",
    "ret",
);

core::arch::global_asm!(
    ".text",
    ".globl pengvin_windows_guarded_zero_lines",
    "pengvin_windows_guarded_zero_lines:",
    "xor eax, eax",
    "test rdx, rdx",
    "jz 3f",
    "xorps xmm0, xmm0",
    "2:",
    "movaps xmmword ptr [rcx], xmm0",
    "movaps xmmword ptr [rcx + 16], xmm0",
    "movaps xmmword ptr [rcx + 32], xmm0",
    "movaps xmmword ptr [rcx + 48], xmm0",
    "add rcx, 64",
    "inc rax",
    "cmp rax, rdx",
    "jb 2b",
    "3:",
    "ret",
    ".globl pengvin_windows_guarded_zero_exit",
    "pengvin_windows_guarded_zero_exit:",
    "ret",
);

core::arch::global_asm!(
    ".text",
    ".globl pengvin_windows_guarded_write",
    "pengvin_windows_guarded_write:",
    "cmp r8, 4",
    "jne 4f",
    "test cl, 3",
    "jnz 4f",
    "mov eax, dword ptr [rdx]",
    "mov dword ptr [rcx], eax",
    "jmp 3f",
    "4:",
    "test r8, r8",
    "jz 3f",
    "2:",
    "mov al, byte ptr [rdx]",
    "mov byte ptr [rcx], al",
    "inc rdx",
    "inc rcx",
    "dec r8",
    "jnz 2b",
    "3:",
    "mov eax, 1",
    "ret",
    ".globl pengvin_windows_guarded_write_exit",
    "pengvin_windows_guarded_write_exit:",
    "xor eax, eax",
    "ret",
);

core::arch::global_asm!(
    ".text",
    ".globl pengvin_windows_guarded_swap",
    "pengvin_windows_guarded_swap:",
    "push rbx",
    "mov r9, rcx",
    "mov r10, rdx",
    "mov rax, qword ptr [r10]",
    "mov rdx, qword ptr [r10 + 8]",
    "mov rbx, qword ptr [r8]",
    "mov rcx, qword ptr [r8 + 8]",
    "lock cmpxchg16b xmmword ptr [r9]",
    "jne 2f",
    "movdqu xmm0, xmmword ptr [r8 + 16]",
    "movdqu xmmword ptr [r9 + 16], xmm0",
    "mov eax, 1",
    "pop rbx",
    "ret",
    "2:",
    "mov eax, 2",
    "pop rbx",
    "ret",
    ".globl pengvin_windows_guarded_swap_exit",
    "pengvin_windows_guarded_swap_exit:",
    "xor eax, eax",
    "pop rbx",
    "ret",
);

unsafe extern "C" {
    fn pengvin_windows_guarded_copy(to: *mut u8, from: *const u8, blocks: usize) -> u32;
    fn pengvin_windows_guarded_slots32(to: *mut u8, from: *const u8, offsets: *const u32, count: usize) -> u32;
    fn pengvin_windows_guarded_rows32(to: *mut u8, from: *const u64, count: usize) -> u32;
    fn pengvin_windows_guarded_exit();
    fn pengvin_windows_guarded_zero_lines(at: *mut u8, lines: usize) -> usize;
    fn pengvin_windows_guarded_zero_exit();
    fn pengvin_windows_guarded_write(to: *mut u8, from: *const u8, len: usize) -> u32;
    fn pengvin_windows_guarded_write_exit();
    fn pengvin_windows_guarded_swap(at: *mut u8, old: *const u8, new: *const u8) -> u32;
    fn pengvin_windows_guarded_swap_exit();
}

fn register_guarded_regions() {
    let add = |index: usize, start: usize, exit: usize| {
        let slot = &REGION_TABLE[index];
        slot[1].store(exit, Ordering::Release);
        slot[2].store(exit, Ordering::Release);
        slot[0].store(start, Ordering::Release);
    };
    add(0, pengvin_windows_guarded_copy as *const () as usize, pengvin_windows_guarded_exit as *const () as usize);
    add(1, pengvin_windows_guarded_zero_lines as *const () as usize, pengvin_windows_guarded_zero_exit as *const () as usize);
    add(2, pengvin_windows_guarded_write as *const () as usize, pengvin_windows_guarded_write_exit as *const () as usize);
    add(3, pengvin_windows_guarded_swap as *const () as usize, pengvin_windows_guarded_swap_exit as *const () as usize);
    CONSUMERS[Order::Guarded as usize].store(guarded as Consumer as usize, Ordering::Release);
}

const CHUNK: usize = 256;

fn sparse_slots32(offsets: &[u32], len: usize) -> bool {
    let [first, .., last] = offsets else {
        return false;
    };
    offsets.len() < len / 32
        && last.checked_sub(*first).map(|n| n as usize + 32) == Some(len)
        && offsets.windows(2).all(|w| {
            let step = w[1].saturating_sub(w[0]);
            step > 0 && step as usize <= crate::mem::PAGE && step.is_multiple_of(32)
        })
}

pub fn read(at: usize, out: &mut [u8]) -> bool {
    read_slots32(at, &[], out)
}

#[inline]
pub(crate) fn read_slots32(at: usize, offsets: &[u32], out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    if install().is_err() {
        return false;
    }
    let Some(end) = at.checked_add(out.len()) else {
        return false;
    };
    if at & 15 == 0 && out.len() & 15 == 0 {
        // SAFETY: a guarded copy into `out`, whose length it is told.
        return unsafe {
            if sparse_slots32(offsets, out.len()) {
                pengvin_windows_guarded_slots32(out.as_mut_ptr(), at as *const u8, offsets.as_ptr(), offsets.len())
            } else {
                pengvin_windows_guarded_copy(out.as_mut_ptr(), at as *const u8, out.len() / 16)
            }
        } != 0;
    }
    let Some(last) = end.checked_next_multiple_of(16) else {
        return false;
    };
    let mut block = at & !15;
    let mut chunk = [0u8; CHUNK];
    while block < last {
        let n = (last - block).min(CHUNK);
        // SAFETY: a guarded copy of `n` bytes into a buffer of `CHUNK`.
        let copied = unsafe { pengvin_windows_guarded_copy(chunk.as_mut_ptr(), block as *const u8, n / 16) };
        if copied == 0 {
            return false;
        }
        let (a, b) = (block.max(at), (block + n).min(end));
        out[a - at..b - at].copy_from_slice(&chunk[a - block..b - block]);
        block += n;
    }
    true
}

pub(crate) fn read_rows32(at: &[u64], out: &mut [[u8; 32]]) -> bool {
    if at.is_empty() {
        return true;
    }
    if at.len() > out.len() || install().is_err() {
        return false;
    }
    // SAFETY: guarded copy of `at.len()` 32-byte rows into `out`.
    unsafe { pengvin_windows_guarded_rows32(out.as_mut_ptr().cast(), at.as_ptr(), at.len()) != 0 }
}

/// # Safety
/// The lines may hold no Rust object, nor bytes any live reference covers.
pub unsafe fn zero_lines(at: usize, lines: usize) -> usize {
    if lines == 0 || at & 63 != 0 || install().is_err() {
        return 0;
    }
    let Some(bytes) = lines.checked_mul(64) else {
        return 0;
    };
    if at.checked_add(bytes).is_none() {
        return 0;
    }
    // SAFETY: guarded 16-byte aligned stores over 64-byte lines the caller vouches hold no Rust
    // memory; any fault exits cleanly through the guarded exit returning the lines done.
    unsafe { pengvin_windows_guarded_zero_lines(at as *mut u8, lines) }
}

/// # Safety
/// As [`write`]'s, for the 32 bytes at `at`.
pub(crate) unsafe fn swap(at: usize, old: &[u8; 32], new: &[u8; 32]) -> Option<bool> {
    if at & 15 != 0 || install().is_err() {
        return None;
    }
    // SAFETY: the caller vouches for the 32 bytes; the guarded block catches faults.
    match unsafe { pengvin_windows_guarded_swap(at as *mut u8, old.as_ptr(), new.as_ptr()) } {
        0 => None,
        swapped => Some(swapped == 1),
    }
}

/// # Safety
/// `at..at + bytes.len()` may hold no Rust object, nor bytes any live reference covers.
pub unsafe fn write(at: usize, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if install().is_err() || at.checked_add(bytes.len()).is_none() {
        return false;
    }
    // SAFETY: guarded copy into `at`, memory the caller vouches is not Rust's; a fault the
    // dirty consumer cannot open exits cleanly through the guarded exit returning 0.
    unsafe { pengvin_windows_guarded_write(at as *mut u8, bytes.as_ptr(), bytes.len()) != 0 }
}

#[allow(dead_code)]
fn _codes(_: NTSTATUS) {
    let _ = (STATUS_BREAKPOINT, STATUS_GUARD_PAGE_VIOLATION, STATUS_STACK_OVERFLOW, EXCEPTION_SINGLE_STEP);
}


