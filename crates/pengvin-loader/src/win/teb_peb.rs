//! On Windows every thread has a real TEB and the process a real PEB, so the Linux loader's
//! fake-TEB machinery is not needed. What remains real here is the TEB stack-bound swap used by
//! fibers and by the runtime when it runs title code on another stack.

use std::cell::Cell;

pub const DLL_PROCESS_DETACH: u32 = 0;
pub const DLL_PROCESS_ATTACH: u32 = 1;
pub const DLL_THREAD_ATTACH: u32 = 2;
pub const DLL_THREAD_DETACH: u32 = 3;

/// This thread's TEB stack bounds: `TEB.NtTib.StackLimit` (`gs:[0x10]`) and `StackBase` (`gs:[0x8]`).
pub fn teb_stack() -> Option<(usize, usize)> {
    let (mut low, mut high): (usize, usize);
    // SAFETY: reads the current thread's TEB NT_TIB fields.
    unsafe {
        std::arch::asm!("mov {}, gs:[0x10]", out(reg) low, options(nostack, readonly, preserves_flags));
        std::arch::asm!("mov {}, gs:[0x8]", out(reg) high, options(nostack, readonly, preserves_flags));
    }
    (low != 0 && high > low).then_some((low, high))
}

pub(crate) fn stack_range() -> Option<(usize, usize)> {
    teb_stack().or_else(|| pengvin_linux::sys::stack().ok().map(|range| (range.start, range.end)))
}

/// Replaces the current thread's TEB stack bounds with `low..high`, answering the previous ones.
///
/// # Safety
/// The range must be a mapped, valid stack for this thread until it is swapped back.
pub unsafe fn swap_teb_stack(low: usize, high: usize) -> Option<(usize, usize)> {
    let prev = teb_stack()?;
    // SAFETY: writes the current thread's TEB NT_TIB stack bounds.
    unsafe {
        std::arch::asm!("mov gs:[0x10], {}", in(reg) low, options(nostack, preserves_flags));
        std::arch::asm!("mov gs:[0x8], {}", in(reg) high, options(nostack, preserves_flags));
    }
    Some(prev)
}

/// The title's TEB/PEB scope: on Windows the real ones are already in place, and only the TEB
/// stack bounds are switched to the title's stack for the lifetime of this value.
pub struct TebPeb {
    prev: Cell<Option<(usize, usize)>>,
}

impl TebPeb {
    pub fn enter(stack_low: usize, stack_high: usize) -> anyhow::Result<Self> {
        // SAFETY: the caller hands us the title's stack bounds.
        let prev = unsafe { swap_teb_stack(stack_low, stack_high) };
        Ok(Self { prev: Cell::new(prev) })
    }

    /// This thread's real TEB (`gs:[0x30]`).
    pub fn teb_base(&self) -> *mut u8 {
        let base: usize;
        // SAFETY: every Windows thread has a TEB at GS; offset 0x30 is its self-pointer.
        unsafe { std::arch::asm!("mov {}, gs:[0x30]", out(reg) base, options(nostack, readonly, preserves_flags)) };
        base as *mut u8
    }
}

impl Drop for TebPeb {
    fn drop(&mut self) {
        if let Some((low, high)) = self.prev.take() {
            // SAFETY: restores the bounds recorded in `enter`.
            let _ = unsafe { swap_teb_stack(low, high) };
        }
    }
}

/// A standalone host thread has its real PEB/TEB already.
///
/// # Safety
/// Safe to call at any time on Windows.
pub unsafe fn set_up_standalone() -> anyhow::Result<()> {
    Ok(())
}

/// # Safety
/// The images are loaded by the OS loader, which set the process up already.
pub unsafe fn set_up_process(_images: &[(usize, &pengvin_pe::ImageInfo)]) -> anyhow::Result<()> {
    Ok(())
}

/// # Safety
/// The image is already registered with the OS loader.
pub unsafe fn add_image(_base: usize, _info: &pengvin_pe::ImageInfo) -> anyhow::Result<()> {
    Ok(())
}

pub fn forget_image(_base: usize) {}

/// `(images with TLS, images with TLS callbacks)`: the OS loader runs them natively.
pub fn tls_summary() -> (usize, usize) {
    (0, 0)
}

pub fn run_module_tls_callbacks(_base: usize, _reason: u32) {}

pub fn notify_thread(_reason: u32) {}

pub fn module_attached(_base: usize) {}

/// Whether a module's thread attach/detach calls can be disabled; Windows provides its own
/// accounting for `DisableThreadLibraryCalls`.
pub fn quiet_thread_calls(base: usize) -> Option<bool> {
    crate::native_loader::module_at(base).map(|_| true)
}
