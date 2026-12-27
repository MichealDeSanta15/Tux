//! Hardware fault guard for `MemoryExtApi::run_guarded` on Windows.
//!
//! The fault router's `ModGuard` place sees the exception, records it in the thread's `JmpBuf`
//! and resumes at the guarded call's return address with the non-volatile registers (including
//! the Win64 non-volatile XMM6-15) restored.

use std::cell::Cell;
use std::ffi::c_void;
use std::mem::offset_of;
use std::sync::OnceLock;

use pengvin_linux::fault::{self, FaultContext, FaultInfo, Order};
use pengvin_loader::title_read::{GuardedFault, call_win64_guarded_at};
use pengvin_mod::hooks::GuardedFn;

const SIGBUS: u32 = 7;
const SIGFPE: u32 = 8;
const SIGILL: u32 = 4;
const SIGSEGV: u32 = 11;

const RBX: usize = 3;
const RSP: usize = 4;
const RBP: usize = 5;
const RSI: usize = 6;
const RDI: usize = 7;
const R12: usize = 12;
const R13: usize = 13;
const R14: usize = 14;
const R15: usize = 15;

/// Saved Win64 non-volatile state for fault recovery.
/// Offsets: regs 0x00 (rbx, rbp, r12, r13, r14, r15, rsp after return, rip), rdi 0x40, rsi 0x48,
/// mxcsr 0x50, faulted 0x54, signal 0x58, rip 0x60, xmm6..15 0x70.
#[repr(C, align(16))]
struct JmpBuf {
    regs: [u64; 8],
    rdi: u64,
    rsi: u64,
    mxcsr: u32,
    faulted: u32,
    signal: u32,
    _pad: u32,
    rip: usize,
    xmm: [u128; 10],
}

impl JmpBuf {
    fn new() -> Self {
        Self {
            regs: [0; 8],
            rdi: 0,
            rsi: 0,
            mxcsr: 0x1F80,
            faulted: 0,
            signal: 0,
            _pad: 0,
            rip: 0,
            xmm: [0; 10],
        }
    }
}

const _: () = {
    assert!(offset_of!(JmpBuf, regs) == 0x00);
    assert!(offset_of!(JmpBuf, rdi) == 0x40);
    assert!(offset_of!(JmpBuf, rsi) == 0x48);
    assert!(offset_of!(JmpBuf, mxcsr) == 0x50);
    assert!(offset_of!(JmpBuf, faulted) == 0x54);
    assert!(offset_of!(JmpBuf, signal) == 0x58);
    assert!(offset_of!(JmpBuf, rip) == 0x60);
    assert!(offset_of!(JmpBuf, xmm) == 0x70);
};

thread_local! {
    static ACTIVE: Cell<*mut JmpBuf> = const { Cell::new(std::ptr::null_mut()) };
}

struct Restore(*mut JmpBuf);

impl Drop for Restore {
    fn drop(&mut self) {
        ACTIVE.set(self.0);
    }
}

pub(crate) unsafe fn call_title(address: usize, args: &[u64; 8]) -> Result<u64, GuardedFault> {
    let _restore = Restore(ACTIVE.replace(std::ptr::null_mut()));
    unsafe { call_win64_guarded_at(address, args) }
}

core::arch::global_asm!(
    ".text",
    ".p2align 4",
    ".globl pengvin_mod_guard_enter",
    "pengvin_mod_guard_enter:",
    // Win64: rcx = buf, rdx = func, r8 = arg
    "mov [rcx + 0x00], rbx",
    "mov [rcx + 0x08], rbp",
    "mov [rcx + 0x10], r12",
    "mov [rcx + 0x18], r13",
    "mov [rcx + 0x20], r14",
    "mov [rcx + 0x28], r15",
    "mov [rcx + 0x40], rdi",
    "mov [rcx + 0x48], rsi",
    "lea rax, [rsp + 8]",
    "mov [rcx + 0x30], rax",
    "mov rax, [rsp]",
    "mov [rcx + 0x38], rax",
    "stmxcsr dword ptr [rcx + 0x50]",
    "movdqu [rcx + 0x70], xmm6",
    "movdqu [rcx + 0x80], xmm7",
    "movdqu [rcx + 0x90], xmm8",
    "movdqu [rcx + 0xa0], xmm9",
    "movdqu [rcx + 0xb0], xmm10",
    "movdqu [rcx + 0xc0], xmm11",
    "movdqu [rcx + 0xd0], xmm12",
    "movdqu [rcx + 0xe0], xmm13",
    "movdqu [rcx + 0xf0], xmm14",
    "movdqu [rcx + 0x100], xmm15",
    "mov rax, rdx",
    "mov rcx, r8",
    "jmp rax",
);

unsafe extern "C" {
    fn pengvin_mod_guard_enter(buf: *mut JmpBuf, func: GuardedFn, arg: usize);
}

fn code_to_signal(code: u32) -> Option<u32> {
    Some(match code {
        0xC000_0005 => SIGSEGV,
        0xC000_0006 | 0x8000_0002 => SIGBUS,
        0xC000_001D | 0xC000_0096 => SIGILL,
        0xC000_0094 | 0xC000_0095 | 0xC000_008D..=0xC000_0093 | 0xC000_02B4 | 0xC000_02B5 => SIGFPE,
        _ => return None,
    })
}

/// The fault router's `ModGuard` consumer.
unsafe fn on_fault(code: u32, info: &FaultInfo, ctx: &mut FaultContext) -> bool {
    let Some(sig) = code_to_signal(code) else {
        return false;
    };
    let Ok(buf) = ACTIVE.try_with(Cell::get) else {
        return false;
    };
    if buf.is_null() {
        return false;
    }
    pengvin_linux::crash::external::mod_fault();
    // SAFETY: `buf` points to this thread's live stack `JmpBuf`.
    let buf = unsafe { &mut *buf };
    if buf.faulted != 0 {
        return false;
    }
    buf.faulted = 1;
    buf.signal = sig;
    buf.rip = info.at;
    let regs = &buf.regs;
    ctx.set_gpr(RBX, regs[0]);
    ctx.set_gpr(RBP, regs[1]);
    ctx.set_gpr(R12, regs[2]);
    ctx.set_gpr(R13, regs[3]);
    ctx.set_gpr(R14, regs[4]);
    ctx.set_gpr(R15, regs[5]);
    ctx.set_gpr(RSP, regs[6]);
    ctx.set_gpr(RDI, buf.rdi);
    ctx.set_gpr(RSI, buf.rsi);
    ctx.clear_direction_flag();
    let raw = ctx.raw();
    raw.MxCsr = buf.mxcsr;
    // SAFETY: XmmRegisters[6..16] are 10 contiguous 16-byte slots for xmm6..xmm15, and `buf.xmm`
    // holds the same 160 bytes.
    unsafe {
        let slots = (&raw mut raw.Anonymous.FltSave.XmmRegisters[6]).cast::<u8>();
        std::ptr::copy_nonoverlapping(buf.xmm.as_ptr().cast::<u8>(), slots, 160);
    }
    ctx.set_rip(regs[7] as usize);
    true
}

fn ensure_installed() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| {
        fault::register(Order::ModGuard, &fault::SIGNALS, on_fault)
            .inspect_err(|why| tracing::error!(%why, "mods: cannot guard callbacks"))
            .is_ok()
    })
}

/// Executes `func(arg)` under the host's `Order::ModGuard` hardware fault handler.
///
/// Returns `Ok(())` on normal return or `Err((signal, fault_rip))` if a synchronous fault occurred.
///
/// # Safety
/// `func` must not unwind across the C ABI boundary and must be valid to call with `arg`.
pub(crate) unsafe fn run_guarded(func: GuardedFn, arg: usize) -> Result<(), (u32, usize)> {
    if !ensure_installed() {
        return Err((0, 0));
    }
    let mut buf = JmpBuf::new();
    let restore = Restore(ACTIVE.replace(&raw mut buf));
    // SAFETY: `buf` stays pinned on this thread's stack until `pengvin_mod_guard_enter` returns
    // (either normally or through the fault router).
    unsafe {
        pengvin_mod_guard_enter(&raw mut buf, func, arg);
    }
    drop(restore);
    if buf.faulted != 0 {
        Err((buf.signal, buf.rip))
    } else {
        Ok(())
    }
}

#[allow(dead_code)]
fn _assert_cvoid(_: *mut c_void) {}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn write_value(arg: usize) {
        let out = unsafe { &mut *(arg as *mut u64) };
        *out = 0xCAFE_BABE;
    }

    unsafe extern "C" fn null_deref(_arg: usize) {
        let p: *const u8 = std::ptr::null();
        let _ = unsafe { std::ptr::read_volatile(p) };
    }

    unsafe extern "C" fn nested_outer(arg: usize) {
        let out = unsafe { &mut *(arg as *mut (bool, u32)) };
        let inner = unsafe { run_guarded(null_deref, 0) };
        match inner {
            Err((sig, rip)) => {
                *out = (rip != 0, sig);
            }
            Ok(()) => {
                *out = (false, 0);
            }
        }
    }

    #[test]
    fn run_guarded_returns_ok_catches_sigsegv_and_supports_nesting() {
        let mut val = 0u64;
        assert_eq!(unsafe { run_guarded(write_value, &raw mut val as usize) }, Ok(()));
        assert_eq!(val, 0xCAFE_BABE);

        let err = unsafe { run_guarded(null_deref, 0) }.unwrap_err();
        assert_eq!(err.0, SIGSEGV);
        assert_ne!(err.1, 0, "faulting RIP must be recorded");

        let mut nested = (false, 0u32);
        assert_eq!(unsafe { run_guarded(nested_outer, &raw mut nested as usize) }, Ok(()));
        assert_eq!(nested, (true, SIGSEGV));
    }
}
