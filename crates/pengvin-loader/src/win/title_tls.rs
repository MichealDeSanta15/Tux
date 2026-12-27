//! The title's static TLS: its index from the main module's TLS directory, and this thread's
//! block from the real TEB's `ThreadLocalStoragePointer`.

use std::sync::atomic::{AtomicU32, Ordering};

static INDEX: AtomicU32 = AtomicU32::new(u32::MAX);

/// # Safety
/// `base` is the title's image `info` describes, mapped, with its TLS set up.
pub unsafe fn remember(base: usize, info: &pengvin_pe::ImageInfo) {
    let Some(tls) = &info.tls else {
        return;
    };
    let dir = (base + tls.directory_rva as usize) as *const u64;
    // SAFETY: the TLS directory is inside the mapped image (the caller's promise); its third
    // field is the address of the title's index, which the native loader wrote.
    let index = unsafe { dir.add(2).read_unaligned() } as usize;
    if index != 0 {
        // SAFETY: the index's address, inside the mapped image.
        let value = unsafe { (index as *const u32).read_unaligned() };
        if value != u32::MAX {
            INDEX.store(value, Ordering::Relaxed);
        }
    }
}

/// Reads the TLS index from the main module's PE TLS directory when the app did not remember it.
fn discover() -> Option<u32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut u8;
    }
    // SAFETY: null asks for the main module.
    let base = unsafe { GetModuleHandleW(std::ptr::null()) };
    if base.is_null() {
        return None;
    }
    // SAFETY: a loaded PE image starts with its DOS header, NT headers and optional header.
    unsafe {
        let dos = base as *const u8;
        let e_lfanew = (dos.add(0x3c) as *const u32).read_unaligned() as usize;
        let nt = dos.add(e_lfanew);
        let opt = nt.add(24);
        let magic = (opt as *const u16).read_unaligned();
        if magic != 0x20b {
            return None;
        }
        // PE32+ DataDirectory[9] is the TLS table.
        let directories = opt.add(112) as *const [u32; 2];
        let tls_rva = (*directories.add(9))[0] as usize;
        if tls_rva == 0 {
            return None;
        }
        let tls = dos.add(tls_rva) as *const u64;
        let address_of_index = tls.add(2).read_unaligned() as *const u32;
        if address_of_index.is_null() {
            return None;
        }
        let value = address_of_index.read_unaligned();
        (value != u32::MAX).then_some(value)
    }
}

pub fn index() -> Option<u32> {
    let remembered = INDEX.load(Ordering::Relaxed);
    if remembered != u32::MAX {
        return Some(remembered);
    }
    let found = discover()?;
    let _ = INDEX.compare_exchange(u32::MAX, found, Ordering::Relaxed, Ordering::Relaxed);
    let index = INDEX.load(Ordering::Relaxed);
    (index != u32::MAX).then_some(index)
}

pub fn title_block() -> Option<usize> {
    let index = index()?;
    let array: usize;
    // SAFETY: reads TEB.ThreadLocalStoragePointer, as the title's own code does.
    unsafe { std::arch::asm!("mov {}, gs:[0x58]", out(reg) array, options(nostack, readonly, preserves_flags)) };
    if array == 0 {
        return None;
    }
    // SAFETY: the OS loader allocated the array with a slot for every module's index.
    let block = unsafe { (array as *const usize).add(index as usize).read() };
    (block != 0).then_some(block)
}
