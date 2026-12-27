//! The Windows memory API, natively: the same names and types the Linux-side emulation exposes,
//! mapped onto the real Win32 calls.

#![allow(non_snake_case)]

use std::ffi::c_void;

use pengvin_linux::mem::Access;

pub const GRANULARITY: usize = 64 << 10;

pub use windows_sys::Win32::System::Memory::{
    MEM_ADDRESS_REQUIREMENTS, MEM_EXTENDED_PARAMETER, MEMORY_BASIC_INFORMATION,
};

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type VIRTUAL_ALLOCATION_TYPE = u32;
pub type VIRTUAL_FREE_TYPE = u32;
pub type PAGE_PROTECTION_FLAGS = u32;
pub type PAGE_TYPE = u32;
pub type UNMAP_VIEW_OF_FILE_FLAGS = u32;
pub type MEM_EXTENDED_PARAMETER_TYPE = i32;

pub const MEM_COMMIT: VIRTUAL_ALLOCATION_TYPE = 4096u32;
pub const MEM_RESERVE: VIRTUAL_ALLOCATION_TYPE = 8192u32;
pub const MEM_DECOMMIT: VIRTUAL_FREE_TYPE = 16384u32;
pub const MEM_RELEASE: VIRTUAL_FREE_TYPE = 32768u32;
pub const MEM_FREE: VIRTUAL_ALLOCATION_TYPE = 65536u32;
pub const MEM_PRIVATE: PAGE_TYPE = 131072u32;
pub const MEM_IMAGE: PAGE_TYPE = 16777216u32;
pub const MEM_MAPPED: PAGE_TYPE = 262144u32;
pub const MEM_RESERVE_PLACEHOLDER: VIRTUAL_ALLOCATION_TYPE = 262144u32;
pub const MEM_REPLACE_PLACEHOLDER: VIRTUAL_ALLOCATION_TYPE = 16384u32;
pub const MEM_PRESERVE_PLACEHOLDER: UNMAP_VIEW_OF_FILE_FLAGS = 2u32;
pub const MEM_COALESCE_PLACEHOLDERS: VIRTUAL_FREE_TYPE = 1u32;
pub const MEM_LARGE_PAGES: VIRTUAL_ALLOCATION_TYPE = 536870912u32;
pub const MEM_WRITE_WATCH: VIRTUAL_ALLOCATION_TYPE = 0x0020_0000;
pub const WRITE_WATCH_FLAG_RESET: u32 = 1;
pub const MEM_RESET: VIRTUAL_ALLOCATION_TYPE = 524288u32;
pub const MEM_RESET_UNDO: VIRTUAL_ALLOCATION_TYPE = 16777216u32;
pub const MEM_TOP_DOWN: VIRTUAL_ALLOCATION_TYPE = 1048576u32;
pub const PAGE_NOACCESS: PAGE_PROTECTION_FLAGS = 1u32;
pub const PAGE_READONLY: PAGE_PROTECTION_FLAGS = 2u32;
pub const PAGE_READWRITE: PAGE_PROTECTION_FLAGS = 4u32;
pub const PAGE_EXECUTE: PAGE_PROTECTION_FLAGS = 16u32;
pub const PAGE_EXECUTE_READ: PAGE_PROTECTION_FLAGS = 32u32;
pub const PAGE_EXECUTE_READWRITE: PAGE_PROTECTION_FLAGS = 64u32;
pub const PAGE_WRITECOPY: PAGE_PROTECTION_FLAGS = 8u32;
pub const PAGE_EXECUTE_WRITECOPY: PAGE_PROTECTION_FLAGS = 128u32;
pub const PAGE_GUARD: PAGE_PROTECTION_FLAGS = 256u32;
pub const PAGE_NOCACHE: PAGE_PROTECTION_FLAGS = 512u32;
pub const PAGE_WRITECOMBINE: PAGE_PROTECTION_FLAGS = 1024u32;
pub const MemExtendedParameterAddressRequirements: MEM_EXTENDED_PARAMETER_TYPE = 1i32;

/// Shell note bits: `NOTE_WATCHED` marks a reservation that asks for write tracking (see `watch`).
pub(crate) const NOTE_WATCHED: u64 = 4;

pub fn access_of(page: PAGE_PROTECTION_FLAGS) -> Option<Access> {
    Some(match page {
        PAGE_NOACCESS => Access::None,
        PAGE_READONLY => Access::Read,
        PAGE_READWRITE => Access::ReadWrite,
        PAGE_EXECUTE_READ => Access::ReadExecute,
        PAGE_EXECUTE_READWRITE => Access::ReadWriteExecute,
        _ => return None,
    })
}

pub fn protection_of(access: Access) -> PAGE_PROTECTION_FLAGS {
    match access {
        Access::None => PAGE_NOACCESS,
        Access::Read => PAGE_READONLY,
        Access::ReadWrite => PAGE_READWRITE,
        Access::ReadExecute => PAGE_EXECUTE_READ,
        Access::ReadWriteExecute => PAGE_EXECUTE_READWRITE,
    }
}

/// The current-process pseudo handle, as the real `GetCurrentProcess` returns it.
pub fn GetCurrentProcess() -> HANDLE {
    usize::MAX as HANDLE
}

pub unsafe fn VirtualAlloc2(
    process: HANDLE,
    baseaddress: *const c_void,
    size: usize,
    allocationtype: VIRTUAL_ALLOCATION_TYPE,
    pageprotection: u32,
    extendedparameters: *mut MEM_EXTENDED_PARAMETER,
    parametercount: u32,
) -> *mut c_void {
    // SAFETY: the caller's Win32 contract.
    unsafe {
        windows_sys::Win32::System::Memory::VirtualAlloc2(
            process,
            baseaddress,
            size,
            allocationtype,
            pageprotection,
            extendedparameters,
            parametercount,
        )
    }
}

pub unsafe extern "system" fn VirtualAlloc(
    lpaddress: *const c_void,
    dwsize: usize,
    flallocationtype: VIRTUAL_ALLOCATION_TYPE,
    flprotect: PAGE_PROTECTION_FLAGS,
) -> *mut c_void {
    // SAFETY: the caller's Win32 contract.
    unsafe { windows_sys::Win32::System::Memory::VirtualAlloc(lpaddress, dwsize, flallocationtype, flprotect) }
}

pub unsafe extern "system" fn VirtualFree(
    lpaddress: *mut c_void,
    dwsize: usize,
    dwfreetype: VIRTUAL_FREE_TYPE,
) -> BOOL {
    // SAFETY: the caller's Win32 contract.
    unsafe { windows_sys::Win32::System::Memory::VirtualFree(lpaddress, dwsize, dwfreetype) }
}

pub unsafe extern "system" fn VirtualProtect(
    lpaddress: *const c_void,
    dwsize: usize,
    flnewprotect: PAGE_PROTECTION_FLAGS,
    lpfloldprotect: *mut PAGE_PROTECTION_FLAGS,
) -> BOOL {
    // SAFETY: the caller's Win32 contract.
    unsafe { windows_sys::Win32::System::Memory::VirtualProtect(lpaddress, dwsize, flnewprotect, lpfloldprotect) }
}

pub unsafe extern "system" fn VirtualQuery(
    lpaddress: *const c_void,
    lpbuffer: *mut MEMORY_BASIC_INFORMATION,
    dwlength: usize,
) -> usize {
    // SAFETY: the caller's Win32 contract.
    unsafe { windows_sys::Win32::System::Memory::VirtualQuery(lpaddress, lpbuffer, dwlength) }
}

/// Resolves a host DLL export (used by the title's import resolution on Linux; on Windows the
/// real loader does this).
pub fn resolve(_dll: &str, _name: &str) -> Option<usize> {
    None
}

/// Who owns a mapped region, as the regions API reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    Free,
    /// The title's own reservations.
    Title,
    /// The title's image, the host's images, PengVIn's own code near the title.
    Image,
    /// Any other mapping: the heap, stacks, the drivers' memory.
    Host,
}

/// What the title's `VirtualQuery` answers for `at`, with its owner.
pub fn describe_all(at: usize) -> Option<(MEMORY_BASIC_INFORMATION, Holder)> {
    use pengvin_linux::mem::{self, Owner};
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid writable output buffer of the right length.
    let wrote = unsafe {
        windows_sys::Win32::System::Memory::VirtualQuery(
            at as *const c_void,
            &mut info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if wrote == 0 {
        return None;
    }
    let holder = if info.State == MEM_FREE {
        Holder::Free
    } else if info.Type == MEM_IMAGE {
        Holder::Image
    } else {
        match mem::query(at) {
            Some(found) => match found.reservation.owner {
                Owner::Title => Holder::Title,
                Owner::Image => Holder::Image,
                Owner::Ours => Holder::Host,
            },
            None => Holder::Host,
        }
    };
    Some((info, holder))
}
