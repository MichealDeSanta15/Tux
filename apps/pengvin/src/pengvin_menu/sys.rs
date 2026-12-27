#![allow(unsafe_code, non_snake_case)]

use std::ffi::c_void;
use std::path::PathBuf;

/// `VirtualAlloc` as the menu engine's hooks call it. On Windows these are the real Win32 calls;
/// on Linux they are served by `pengvin-linux`'s memory table with an `mmap` fallback.
#[cfg(windows)]
pub unsafe fn VirtualAlloc(addr: *mut c_void, size: usize, ty: u32, protect: u32) -> *mut c_void {
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    let ty = if ty == 0 { MEM_COMMIT | MEM_RESERVE } else { ty };
    // SAFETY: the caller passes Win32 arguments; the OS checks the address.
    unsafe { windows_sys::Win32::System::Memory::VirtualAlloc(addr, size, ty, protect) }
}

#[cfg(unix)]
pub unsafe fn VirtualAlloc(addr: *mut c_void, size: usize, _ty: u32, protect: u32) -> *mut c_void {
    use pengvin_linux::mem::{Access, Owner, Place};
    let access = match protect {
        0x40 => Access::ReadWriteExecute,
        0x20 => Access::ReadExecute,
        0x04 => Access::ReadWrite,
        0x02 => Access::Read,
        _ => Access::ReadWriteExecute,
    };
    let page = 0x1000usize;
    let commit_len = (size + page - 1) & !(page - 1);
    let gran = 0x10000usize;
    let reserve_len = (commit_len + gran - 1) & !(gran - 1);
    let place = if addr.is_null() {
        Place::Anywhere
    } else {
        Place::At((addr as usize) & !(gran - 1))
    };
    if let Ok(base) = pengvin_linux::mem::reserve(place, reserve_len, gran, Owner::Ours) {
        if pengvin_linux::mem::commit(base, commit_len, access).is_ok() {
            return base as *mut c_void;
        }
        let _ = pengvin_linux::mem::release(base);
    }
    let prot = access.bits();
    let mut flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    if !addr.is_null() {
        flags |= libc::MAP_FIXED_NOREPLACE;
    }
    let p = unsafe { libc::mmap(addr, commit_len, prot, flags, -1, 0) };
    if p == libc::MAP_FAILED {
        std::ptr::null_mut()
    } else {
        p
    }
}

#[cfg(windows)]
pub unsafe fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32 {
    let mut previous = 0u32;
    // SAFETY: the caller passes a mapped address and valid out-pointer (checked here).
    let ok = unsafe {
        windows_sys::Win32::System::Memory::VirtualProtect(addr, size, new, &mut previous)
    };
    if !old.is_null() {
        // SAFETY: non-null out-pointer accepted by the caller's Win32 contract.
        unsafe { *old = previous };
    }
    if ok != 0 { 1 } else { 0 }
}

#[cfg(unix)]
pub unsafe fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32 {
    let page = 0x1000usize;
    let start = (addr as usize) & !(page - 1);
    let end = ((addr as usize) + size + page - 1) & !(page - 1);
    let prot = match new {
        0x40 => libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        0x20 => libc::PROT_READ | libc::PROT_EXEC,
        0x04 => libc::PROT_READ | libc::PROT_WRITE,
        0x02 => libc::PROT_READ,
        _ => libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
    };
    if !old.is_null() {
        unsafe { *old = if new == 0x40 { 0x20 } else { 0x04 } };
    }
    let rc = unsafe { libc::mprotect(start as *mut c_void, end - start, prot) };
    if rc == 0 { 1 } else { 0 }
}

#[cfg(windows)]
pub unsafe fn FlushInstructionCache(process: *mut c_void, base: *const c_void, size: usize) -> i32 {
    // SAFETY: forwarding the caller's Win32 arguments.
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache(process, base, size)
    }
}

#[cfg(unix)]
pub unsafe fn FlushInstructionCache(_proc: *mut c_void, _base: *const c_void, _size: usize) -> i32 {
    1
}

#[cfg(windows)]
pub unsafe fn GetCurrentProcess() -> *mut c_void {
    (-1isize) as *mut c_void
}

#[cfg(unix)]
pub unsafe fn GetCurrentProcess() -> *mut c_void {
    std::ptr::null_mut()
}

pub fn peek(addr: usize, n: usize) -> Option<Vec<u8>> {
    if n == 0 || addr < 0x10000 || addr.checked_add(n)? > 1 << 47 {
        return None;
    }
    let mut bytes = vec![0; n];
    pengvin_loader::title_read::read(addr as u64, &mut bytes).then_some(bytes)
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default()
}
