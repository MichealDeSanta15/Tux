//! On Windows every thread has a real TEB and the process a real PEB, so the Linux loader's
//! fake-TEB machinery is not needed. What remains real here is the TEB stack-bound swap used by
//! fibers and by the runtime when it runs title code on another stack.
//!
//! Static TLS is where Windows and the title disagree: Windows gives the host executable
//! (`pengvin.exe`) slot 0 of every thread's TEB TLS pointer array, while the title's code reads
//! its own TLS at slot 0 directly (it was linked as the main executable). The host executable's
//! TLS is therefore moved to an extra loader-assigned slot: a carrier DLL whose TLS template is
//! the host executable's own template is loaded through Windows' loader, which gives every
//! thread a block of that template in the new slot. The host's `_tls_index` then names the new
//! slot, and title threads put the title's TLS block in slot 0 for the lifetime of their title
//! scope (leaving the host's block in its slot untouched).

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

/// The title's TEB/PEB scope: on Windows the real ones are already in place, the TEB stack
/// bounds are switched to the title's stack, and slot 0 of the thread's TLS array shows the
/// title's TLS block for the lifetime of this value.
pub struct TebPeb {
    prev: Cell<Option<(usize, usize)>>,
    tls: Option<TitleTls>,
}

impl TebPeb {
    pub fn enter(stack_low: usize, stack_high: usize) -> anyhow::Result<Self> {
        let tls = install_thread_tls();
        // SAFETY: the caller hands us the title's stack bounds.
        let prev = unsafe { swap_teb_stack(stack_low, stack_high) };
        Ok(Self { prev: Cell::new(prev), tls })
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
        // Put the block slot 0 held before the scope back.
        drop(self.tls.take());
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

#[path = "tls_carrier.rs"]
mod tls_carrier;

/// One mapped image's static TLS and TLS callbacks.
struct TlsImage {
    base: usize,
    callbacks: Vec<usize>,
}

struct MainTemplate {
    bytes: Vec<u8>,
    zero_fill: u32,
}

static TLS_IMAGES: std::sync::Mutex<Vec<TlsImage>> = std::sync::Mutex::new(Vec::new());
/// The main image's TLS template: every title thread's block starts as a copy of it.
static MAIN_TEMPLATE: std::sync::Mutex<Option<MainTemplate>> = std::sync::Mutex::new(None);

/// A title thread's title TLS block, shown at slot 0 of the thread's TLS array until dropped.
pub struct TitleTls {
    array: usize,
    previous: usize,
    #[allow(dead_code)]
    block: Box<[u8]>,
}

impl Drop for TitleTls {
    fn drop(&mut self) {
        // SAFETY: restores the block slot 0 held before `install_thread_tls`.
        unsafe { *((self.array as *mut usize)) = self.previous };
    }
}

/// Installs this thread's title TLS view: slot 0 of the thread's TLS array shows a fresh block
/// copied from the main image's TLS template. The host executable's TLS lives in its own
/// relocated slot (see the module docs), so it is left alone. `None` before the main image has
/// been set up (or when it has no static TLS).
pub fn install_thread_tls() -> Option<TitleTls> {
    let template = {
        let guard = MAIN_TEMPLATE.lock().unwrap_or_else(|e| e.into_inner());
        let found = guard.as_ref()?;
        MainTemplate {
            bytes: found.bytes.clone(),
            zero_fill: found.zero_fill,
        }
    };
    let array: usize;
    // SAFETY: reads TEB.ThreadLocalStoragePointer.
    unsafe { std::arch::asm!("mov {}, gs:[0x58]", out(reg) array, options(nostack, readonly, preserves_flags)) };
    if array == 0 {
        return None;
    }
    let total = (template.bytes.len() + template.zero_fill as usize).max(16) + 16;
    let mut block = vec![0u8; total].into_boxed_slice();
    block[..template.bytes.len()].copy_from_slice(&template.bytes);
    // SAFETY: slot 0 of this thread's TLS array; the guard puts the previous block back.
    let previous = unsafe { std::ptr::replace(array as *mut usize, block.as_ptr() as usize) };
    Some(TitleTls {
        array,
        previous,
        block,
    })
}

/// Gives `base`'s image a static TLS block of its own and remembers its TLS callbacks.
///
/// The main image (the title executable) reads its TLS at slot 0 directly, so its index stays 0
/// and each title thread's TLS array puts the title's block there (see [`install_thread_tls`]).
/// The other mapped images (the title's own DLLs) name their TLS through their `_tls_index`
/// variable, which a carrier DLL loaded through the Windows loader fills with a loader-assigned
/// index whose block Windows prepares for every thread.
///
/// # Safety
/// `base` is mapped at `info` and its TLS directory and index variable are writable.
unsafe fn install_image(base: usize, info: &pengvin_pe::ImageInfo, main: bool) -> anyhow::Result<()> {
    let Some(tls) = &info.tls else {
        return Ok(());
    };
    let dir = (base + tls.directory_rva as usize) as *const u64;
    // SAFETY: the TLS directory lies inside the mapped image, as its fields' promises.
    let (start, end, index_va, callbacks_va, zero_fill) = unsafe {
        (
            dir.add(0).read_unaligned() as usize,
            dir.add(1).read_unaligned() as usize,
            dir.add(2).read_unaligned() as usize,
            dir.add(3).read_unaligned() as usize,
            (dir.add(4) as *const u32).read_unaligned(),
        )
    };
    let len = end.saturating_sub(start);
    let template: &[u8] = if len != 0 {
        // SAFETY: the raw data is the image's own `.tls` template (the Start..End range).
        unsafe { std::slice::from_raw_parts(start as *const u8, len) }
    } else {
        &[]
    };
    if main {
        if index_va != 0 {
            // SAFETY: the image's `_tls_index` variable; no title code has read it yet.
            unsafe { (index_va as *mut u32).write(0) };
        }
        *MAIN_TEMPLATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(MainTemplate {
            bytes: template.to_vec(),
            zero_fill,
        });
    } else {
        let index = tls_carrier::load(template, zero_fill, &format!("{base:x}"))
            .map_err(|why| anyhow::anyhow!("static TLS for {base:#x}: {why}"))?;
        if index_va != 0 {
            // SAFETY: the image's `_tls_index` variable; no title code has read it yet.
            unsafe { (index_va as *mut u32).write(index) };
        }
    }
    let mut callbacks = Vec::new();
    if callbacks_va != 0 {
        let mut at = callbacks_va as *const u64;
        loop {
            // SAFETY: a null-terminated array of callback addresses inside the image.
            let cb = unsafe { at.read_unaligned() };
            if cb == 0 {
                break;
            }
            callbacks.push(cb as usize);
            // SAFETY: the loop advances only past non-null entries of the same array.
            at = unsafe { at.add(1) };
        }
    }
    TLS_IMAGES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(TlsImage { base, callbacks });
    Ok(())
}

// ---- host executable TLS relocation ----

/// The host executable's module base, or null.
fn exe_base() -> *const u8 {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    // SAFETY: null asks for the main module.
    unsafe { GetModuleHandleW(std::ptr::null()) as *const u8 }
}

/// The main image's TLS directory (Start, End, AddressOfIndex, SizeOfZeroFill).
///
/// # Safety
/// `base` is the mapped main image.
unsafe fn exe_tls(base: *const u8) -> Option<(usize, usize, *mut u32, u32)> {
    // SAFETY: a mapped PE image starts with its DOS header and NT headers.
    unsafe {
        let e_lfanew = (base.add(0x3c) as *const u32).read_unaligned() as usize;
        let opt = base.add(e_lfanew).add(24);
        let magic = (opt as *const u16).read_unaligned();
        let dirs = opt.add(if magic == 0x20b { 112 } else { 96 }) as *const u32;
        let tls_rva = dirs.add(9 * 2).read_unaligned() as usize;
        if tls_rva == 0 {
            return None;
        }
        let tls = base.add(tls_rva) as *const u64;
        let start = tls.add(0).read_unaligned() as usize;
        let end = tls.add(1).read_unaligned() as usize;
        let index_va = tls.add(2).read_unaligned() as *mut u32;
        let zero_fill = (tls.add(4) as *const u32).read_unaligned();
        Some((start, end, index_va, zero_fill))
    }
}

/// Moves the host executable's static TLS out of slot 0: loads a carrier DLL whose TLS template
/// is the executable's own template, so Windows' loader gives every thread a block of it in a
/// fresh loader slot, then points the executable's `_tls_index` at that slot.
fn relocate_host_tls() -> anyhow::Result<u32> {
    let base = exe_base();
    // SAFETY: the main image is mapped by the OS loader.
    let (start, end, index_va, zero_fill) = unsafe { exe_tls(base) }
        .ok_or_else(|| anyhow::anyhow!("host TLS: the executable has no TLS directory"))?;
    let len = end.saturating_sub(start);
    // SAFETY: the template is the executable's own TLS raw data.
    let template: &[u8] = if len != 0 { unsafe { std::slice::from_raw_parts(start as *const u8, len) } } else { &[] };
    let slot = tls_carrier::load(template, zero_fill, "host").map_err(|why| anyhow::anyhow!("host TLS: {why}"))?;
    if !index_va.is_null() {
        // SAFETY: the executable's `_tls_index` variable.
        unsafe { index_va.write(slot) };
    }
    Ok(slot)
}

fn thread_begin() -> Box<dyn std::any::Any> {
    let tls = install_thread_tls();
    notify_thread(DLL_THREAD_ATTACH);
    Box::new(tls)
}

fn thread_end() {
    notify_thread(DLL_THREAD_DETACH);
}

/// # Safety
/// Every image is mapped as `info` says; none has run title code yet.
pub unsafe fn set_up_process(images: &[(usize, &pengvin_pe::ImageInfo)]) -> anyhow::Result<()> {
    for (index, &(base, info)) in images.iter().enumerate() {
        // SAFETY: the caller's promise.
        unsafe { install_image(base, info, index == 0)? };
    }
    let slot = relocate_host_tls()?;
    tracing::info!(slot, "host TLS: executable TLS moved to a loader slot");
    pengvin_win32::thread::set_thread_hooks(thread_begin, thread_end);
    Ok(())
}

/// # Safety
/// The image is mapped as `info` says; none of its code has run yet and its data is writable.
pub unsafe fn add_image(base: usize, info: &pengvin_pe::ImageInfo) -> anyhow::Result<()> {
    // SAFETY: the caller's promise.
    unsafe { install_image(base, info, false) }
}

pub fn forget_image(base: usize) {
    TLS_IMAGES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|image| image.base != base);
}

/// `(images with static TLS, images with TLS callbacks)`.
pub fn tls_summary() -> (usize, usize) {
    let images = TLS_IMAGES.lock().unwrap_or_else(|e| e.into_inner());
    (images.len(), images.iter().map(|image| image.callbacks.len()).sum())
}

type TlsCallback = unsafe extern "win64" fn(*mut std::ffi::c_void, u32, *mut std::ffi::c_void);

pub fn run_module_tls_callbacks(base: usize, reason: u32) {
    let callbacks: Vec<usize> = TLS_IMAGES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|image| image.base == base)
        .flat_map(|image| image.callbacks.iter().copied())
        .collect();
    for cb in callbacks {
        // SAFETY: a callback address from the image's TLS directory, run as Windows runs it.
        let callback: TlsCallback = unsafe { std::mem::transmute(cb) };
        // SAFETY: the image is mapped and its TLS is set up.
        unsafe { callback(base as *mut std::ffi::c_void, reason, std::ptr::null_mut()) };
    }
}

/// Runs every registered image's TLS callbacks for this thread's attach or detach; images
/// without callbacks are skipped.
pub fn notify_thread(reason: u32) {
    let bases: Vec<usize> = {
        let images = TLS_IMAGES.lock().unwrap_or_else(|e| e.into_inner());
        let mut bases: Vec<usize> = images
            .iter()
            .filter(|image| !image.callbacks.is_empty())
            .map(|image| image.base)
            .collect();
        if reason == DLL_THREAD_DETACH {
            bases.reverse();
        }
        bases
    };
    for base in bases {
        run_module_tls_callbacks(base, reason);
    }
}

pub fn module_attached(_base: usize) {}

/// Whether a module's thread attach/detach calls can be disabled; Windows provides its own
/// accounting for `DisableThreadLibraryCalls`.
pub fn quiet_thread_calls(base: usize) -> Option<bool> {
    crate::native_loader::module_at(base).map(|_| true)
}
