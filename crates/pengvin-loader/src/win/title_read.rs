//! Guarded title memory access, pattern scanning, Win64 fault-recovered calls, and thread context
//! helpers, for a native Windows host.
//!
//! The Linux version recovers from hardware faults in title code through POSIX signals and a
//! `ucontext_t`. Here the same job is done by a vectored exception handler registered at the
//! fault router's `Title` place: when a guarded call is active, the handler moves the thread back
//! to the guarded-call frame and makes it return the fault's signal number.

use std::cell::Cell;
use std::mem::offset_of;
use std::sync::Once;

use pengvin_linux::fault::{FaultContext, FaultInfo, Order};

const MIN_VALID_ADDR: usize = 0x1_0000;

// Signal numbers kept from the Unix side: callers compare against these names, not OS values.
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGILL: u32 = 4;
pub const SIGSEGV: u32 = 11;

// Register indices in the unwind-code order used by `pengvin_linux::fault::FaultContext`.
const RAX: usize = 0;
const RSP: usize = 4;
const RBP: usize = 5;
const RBX: usize = 3;
const R12: usize = 12;
const R13: usize = 13;
const R14: usize = 14;
const R15: usize = 15;

pub fn read(at: u64, out: &mut [u8]) -> bool {
    at >= MIN_VALID_ADDR as u64 && pengvin_linux::fault::read(at as usize, out)
}

/// Safely writes `data` into `address` using guarded memory access, returning `false` on
/// unmapped or read-only pages without terminating the process.
pub fn write(address: usize, data: &[u8]) -> bool {
    if address < MIN_VALID_ADDR || address.checked_add(data.len()).is_none() {
        return false;
    }
    if data.is_empty() {
        return true;
    }
    // SAFETY: the guarded write catches faults in its own guarded region and reports `Err`.
    unsafe { pengvin_linux::title::write_unchecked(address, data).is_ok() }
}

/// Probes whether `[address, address + len)` is readable across all spanned pages without
/// copying the entire range.
pub fn is_readable(address: usize, len: usize) -> bool {
    if address < MIN_VALID_ADDR {
        return false;
    }
    let Some(end) = address.checked_add(len) else {
        return false;
    };
    if len == 0 {
        return true;
    }
    let page = pengvin_linux::mem::page_size();
    let mut probe = [0u8; 1];
    let mut cur = address;
    loop {
        if !read(cur as u64, &mut probe) {
            return false;
        }
        let next_page = (cur & !(page - 1)).checked_add(page);
        match next_page {
            Some(next) if next < end => cur = next,
            _ => break,
        }
    }
    true
}

/// The current thread's real Win32 thread ID, from `TEB.ClientId.UniqueThread` (`gs:[0x48]`).
pub fn win32_tid() -> u32 {
    let tid: usize;
    // SAFETY: every Windows thread has a TEB at GS; offset 0x48 is ClientId.UniqueThread.
    unsafe {
        std::arch::asm!("mov {}, gs:[0x48]", out(reg) tid, options(nostack, readonly, preserves_flags));
    }
    tid as u32
}

/// Returns the current thread's title static TLS block address, or `0` if unavailable.
pub fn title_tls_block() -> usize {
    crate::title_tls::title_block().unwrap_or(0)
}

fn parse_ida_pattern(pattern: &str) -> Option<Vec<Option<u8>>> {
    let mut out = Vec::new();
    for token in pattern.split_whitespace() {
        if token == "?" || token == "??" {
            out.push(None);
        } else if token.len() == 2 {
            let byte = u8::from_str_radix(token, 16).ok()?;
            out.push(Some(byte));
        } else {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Scans `[start, start + len)` for an IDA-style hex pattern using chunked guarded reads across
/// page boundaries.
pub fn find_pattern(start: usize, len: usize, pattern: &str) -> Option<usize> {
    let mut first = None;
    for_each_pattern_match(start, len, pattern, |at| {
        first = Some(at);
        false
    });
    first
}

/// Like [`find_pattern`], but hands every match, in address order, to `on_match` until it returns
/// `false`. Returns `false` for an invalid range or pattern.
pub fn for_each_pattern_match(
    start: usize,
    len: usize,
    pattern: &str,
    mut on_match: impl FnMut(usize) -> bool,
) -> bool {
    if start < MIN_VALID_ADDR {
        return false;
    }
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    let Some(needle) = parse_ida_pattern(pattern) else {
        return false;
    };
    let pat_len = needle.len();
    if len < pat_len {
        return true;
    }

    let anchor = needle
        .iter()
        .enumerate()
        .find_map(|(i, b)| b.map(|v| (i, v)));
    let page = pengvin_linux::mem::page_size();
    let carry_cap = pat_len - 1;
    let mut buf = vec![0u8; carry_cap + page];
    let mut carry = 0usize;
    let mut cur = start;

    while cur < end {
        let page_end = (cur & !(page - 1))
            .checked_add(page)
            .map_or(end, |next| next.min(end));
        let chunk_len = page_end - cur;
        if !read(cur as u64, &mut buf[carry..carry + chunk_len]) {
            carry = 0;
            cur = page_end;
            continue;
        }
        let total = carry + chunk_len;
        if total >= pat_len {
            let limit = total - pat_len + 1;
            let hay = &buf[..total];
            let mut pos = 0usize;
            while pos < limit {
                if let Some((anchor_off, anchor_byte)) = anchor {
                    let Some(rel) = hay[pos + anchor_off..limit + anchor_off]
                        .iter()
                        .position(|&b| b == anchor_byte)
                    else {
                        break;
                    };
                    pos += rel;
                }
                let matched = needle
                    .iter()
                    .enumerate()
                    .all(|(i, want)| want.is_none_or(|b| hay[pos + i] == b));
                if matched && !on_match(cur - carry + pos) {
                    return true;
                }
                pos += 1;
            }
        }
        let next_carry = carry_cap.min(total);
        if next_carry > 0 {
            buf.copy_within(total - next_carry..total, 0);
        }
        carry = next_carry;
        cur = page_end;
    }
    true
}

// ---------------------------------------------------------------------------
// Fault-guarded Win64 call recovery
// ---------------------------------------------------------------------------

#[repr(C)]
struct CallRecovery {
    rsp: u64,       // 0x00
    rbp: u64,       // 0x08
    rbx: u64,       // 0x10
    r12: u64,       // 0x18
    r13: u64,       // 0x20
    r14: u64,       // 0x28
    r15: u64,       // 0x30
    mxcsr: u32,     // 0x38
    armed: u32,     // 0x3C
    fault_sig: u32, // 0x40
    _pad: u32,      // 0x44
    fault_rip: u64, // 0x48
    fault_addr: u64, // 0x50
}

const _: () = {
    assert!(offset_of!(CallRecovery, rsp) == 0x00);
    assert!(offset_of!(CallRecovery, rbp) == 0x08);
    assert!(offset_of!(CallRecovery, rbx) == 0x10);
    assert!(offset_of!(CallRecovery, r12) == 0x18);
    assert!(offset_of!(CallRecovery, r13) == 0x20);
    assert!(offset_of!(CallRecovery, r14) == 0x28);
    assert!(offset_of!(CallRecovery, r15) == 0x30);
    assert!(offset_of!(CallRecovery, mxcsr) == 0x38);
    assert!(offset_of!(CallRecovery, armed) == 0x3C);
    assert!(offset_of!(CallRecovery, fault_sig) == 0x40);
};

impl Default for CallRecovery {
    fn default() -> Self {
        Self {
            rsp: 0,
            rbp: 0,
            rbx: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            mxcsr: 0x1F80,
            armed: 0,
            fault_sig: 0,
            _pad: 0,
            fault_rip: 0,
            fault_addr: 0,
        }
    }
}

thread_local! {
    static CURRENT_RECOVERY: Cell<*mut CallRecovery> = const { Cell::new(std::ptr::null_mut()) };
}

static CALL_GUARD_INIT: Once = Once::new();

// Windows x64 ABI: rcx = target, rdx = args, r8 = recovery, r9 = out_ret.
// `r13` is kept holding the recovery pointer across the call (it is callee-saved), so the
// exception recovery entry can reach the saved state through it, exactly as on the Unix side.
core::arch::global_asm!(
    ".text",
    ".p2align 4",
    ".globl pengvin_title_guarded_call",
    "pengvin_title_guarded_call:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov r12, r9",
    "mov r13, r8",
    "mov [r13 + 0x00], rsp",
    "mov [r13 + 0x08], rbp",
    "mov [r13 + 0x10], rbx",
    "mov [r13 + 0x18], r12",
    "mov [r13 + 0x20], r13",
    "mov [r13 + 0x28], r14",
    "mov [r13 + 0x30], r15",
    "stmxcsr dword ptr [r13 + 0x38]",
    // After six pushes rsp is 8 mod 16; sub 0x48 aligns it to 16 for the call and leaves
    // 32 bytes of shadow space plus slots for the four stack arguments.
    "sub rsp, 0x48",
    "mov r10, rcx",
    "mov rax, [rdx + 0x20]",
    "mov [rsp + 0x20], rax",
    "mov rax, [rdx + 0x28]",
    "mov [rsp + 0x28], rax",
    "mov rax, [rdx + 0x30]",
    "mov [rsp + 0x30], rax",
    "mov rax, [rdx + 0x38]",
    "mov [rsp + 0x38], rax",
    "mov rcx, [rdx + 0x00]",
    "mov r11, [rdx + 0x10]",
    "mov rax, [rdx + 0x18]",
    "mov rdx, [rdx + 0x08]",
    "mov r8, r11",
    "mov r9, rax",
    "mov rax, r10",
    "mov dword ptr [r13 + 0x3C], 1",
    "call rax",
    "mov dword ptr [r13 + 0x3C], 0",
    "add rsp, 0x48",
    "mov [r12], rax",
    "xor eax, eax",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",

    ".p2align 4",
    ".globl pengvin_title_guarded_call_abort",
    "pengvin_title_guarded_call_abort:",
    // Entered by the exception handler with rsp = saved frame, r13 = recovery, eax = signal.
    "mov dword ptr [r13 + 0x3C], 0",
    "ldmxcsr dword ptr [r13 + 0x38]",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
);

unsafe extern "C" {
    fn pengvin_title_guarded_call(
        target: usize,
        args: *const u64,
        recovery: *mut CallRecovery,
        out_ret: *mut u64,
    ) -> u32;
    fn pengvin_title_guarded_call_abort();
}

fn hardware_code_to_signal(code: u32) -> Option<u32> {
    Some(match code {
        0xC000_0005 => SIGSEGV,                         // EXCEPTION_ACCESS_VIOLATION
        0xC000_0006 | 0x8000_0002 => SIGBUS,            // IN_PAGE_ERROR | DATATYPE_MISALIGNMENT
        0xC000_001D | 0xC000_0096 => SIGILL,            // ILLEGAL_INSTRUCTION | PRIV_INSTRUCTION
        0xC000_0094 | 0xC000_0095 => SIGFPE,            // INT_DIVIDE_BY_ZERO | INT_OVERFLOW
        0xC000_008D..=0xC000_0093 => SIGFPE,            // floating-point exceptions
        0xC000_02B4 | 0xC000_02B5 => SIGFPE,            // FLOAT_MULTIPLE_FAULTS | _TRAPS
        _ => return None,
    })
}

/// The fault router's `Title` consumer: last-chance recovery for hardware faults raised while a
/// [`call_win64_guarded`] call is active.
unsafe fn guarded_fault(code: u32, info: &FaultInfo, ctx: &mut FaultContext) -> bool {
    let Some(sig) = hardware_code_to_signal(code) else {
        return false;
    };
    let rec_ptr = CURRENT_RECOVERY
        .try_with(Cell::get)
        .unwrap_or(std::ptr::null_mut());
    if rec_ptr.is_null() {
        return false;
    }
    // SAFETY: `rec_ptr` points to this thread's live stack `CallRecovery` frame.
    let rec = unsafe { &mut *rec_ptr };
    if rec.armed == 0 {
        return false;
    }
    rec.armed = 0;
    rec.fault_sig = sig;
    rec.fault_rip = info.at as u64;
    rec.fault_addr = if code == 0xC000_0005 { info.address as u64 } else { 0 };
    ctx.set_gpr(RSP, rec.rsp);
    ctx.set_gpr(RBP, rec.rbp);
    ctx.set_gpr(RBX, rec.rbx);
    ctx.set_gpr(R12, rec.r12);
    ctx.set_gpr(R13, rec.r13);
    ctx.set_gpr(R14, rec.r14);
    ctx.set_gpr(R15, rec.r15);
    ctx.set_gpr(RAX, u64::from(sig));
    ctx.clear_direction_flag();
    ctx.set_rip(pengvin_title_guarded_call_abort as *const () as usize);
    true
}

pub(crate) fn call_is_guarded() -> bool {
    CURRENT_RECOVERY.try_with(Cell::get).is_ok_and(|rec| !rec.is_null() && unsafe { (*rec).armed } != 0)
}

fn ensure_call_guard_installed() {
    CALL_GUARD_INIT.call_once(|| {
        let _ = pengvin_linux::fault::register(Order::Title, &[], guarded_fault);
    });
}

/// Invokes a Win64 function pointer `extern "win64" fn(u64 x 8) -> u64` inside a fault recovery
/// scope. If a hardware fault is raised during execution, unwinds the call safely and returns
/// `Err(signal)` instead of terminating the process.
///
/// # Safety
/// `target` must point to a valid Win64 callable function expecting at most 8 integer/pointer
/// arguments (or be an address whose fault the caller expects to catch as `Err(sig)`).
pub unsafe fn call_win64_guarded(target: usize, args: &[u64; 8]) -> Result<u64, u32> {
    // SAFETY: the caller's contract.
    unsafe { call_win64_guarded_at(target, args) }.map_err(|fault| fault.sig)
}

/// A fault [`call_win64_guarded_at`] recovered from: its signal, the instruction that raised it and
/// the address it touched (0 when the fault names none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardedFault {
    pub sig: u32,
    pub rip: u64,
    pub addr: u64,
}

/// [`call_win64_guarded`], telling where a fault happened.
///
/// # Safety
/// As [`call_win64_guarded`].
pub unsafe fn call_win64_guarded_at(target: usize, args: &[u64; 8]) -> Result<u64, GuardedFault> {
    if target < MIN_VALID_ADDR {
        return Err(GuardedFault { sig: SIGSEGV, rip: target as u64, addr: target as u64 });
    }
    ensure_call_guard_installed();

    struct Restore(*mut CallRecovery);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT_RECOVERY.with(|slot| slot.set(self.0));
        }
    }

    let mut recovery = CallRecovery::default();
    let mut ret = 0u64;
    let prev = CURRENT_RECOVERY.with(|slot| slot.replace(&raw mut recovery));
    let _restore = Restore(prev);

    // SAFETY: `recovery` and `ret` are pinned stack locals valid until return; `CURRENT_RECOVERY`
    // is always restored by `_restore`.
    let sig = unsafe {
        pengvin_title_guarded_call(target, args.as_ptr(), &raw mut recovery, &raw mut ret)
    };
    if sig == 0 {
        Ok(ret)
    } else {
        Err(GuardedFault { sig, rip: recovery.fault_rip, addr: recovery.fault_addr })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_win64_guarded_returns_value_and_recovers_from_faults() {
        extern "win64" fn sum8(
            a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64,
        ) -> u64 {
            a + b + c + d + e + f + g + h
        }
        extern "win64" fn null_deref(_: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
            // SAFETY: intentional fault recovered by `call_win64_guarded`.
            unsafe { std::ptr::read_volatile(0x10 as *const u64) }
        }
        extern "win64" fn illegal_insn(_: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
            // SAFETY: intentional fault recovered by `call_win64_guarded`.
            unsafe { std::arch::asm!("ud2", options(noreturn)) }
        }
        extern "win64" fn div_zero(_: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
            let zero = std::hint::black_box(0u64);
            std::hint::black_box(100u64) / zero
        }

        let args = [1, 2, 3, 4, 5, 6, 7, 8];
        // SAFETY: `sum8` is a valid Win64 function matching the signature.
        let ok = unsafe { call_win64_guarded(sum8 as *const () as usize, &args) };
        assert_eq!(ok, Ok(36));

        // SAFETY: intentional fault tests recovered by `call_win64_guarded`.
        for (name, target, want) in [
            ("null target", 0usize, SIGSEGV),
            ("null deref", null_deref as *const () as usize, SIGSEGV),
            ("illegal instruction", illegal_insn as *const () as usize, SIGILL),
            ("divide by zero", div_zero as *const () as usize, SIGFPE),
        ] {
            let res = unsafe { call_win64_guarded(target, &[0; 8]) };
            assert_eq!(res, Err(want), "{name}");
        }
    }
}
