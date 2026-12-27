//! Raw Win32 virtual-memory primitives for the title memory table: placeholders
//! (`VirtualAlloc2(MEM_RESERVE_PLACEHOLDER)`), section views replacing them (`MapViewOfFile3`),
//! and querying.

#![allow(clippy::undocumented_unsafe_blocks)]

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile3, MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS,
    MEM_COMMIT, MEM_FREE, MEM_MAPPED, MEM_PRIVATE, MEM_RELEASE, MEM_REPLACE_PLACEHOLDER,
    MEM_RESERVE, MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, UnmapViewOfFile2,
    VirtualAlloc2, VirtualFree, VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::{Access, Refused, PAGE};

pub const GRAN: usize = 64 << 10;
pub const MEM_COALESCE_PLACEHOLDERS: u32 = 0x1;
pub const MEM_PRESERVE_PLACEHOLDER: u32 = 0x2;

pub fn prot(access: Access) -> u32 {
    match access {
        Access::None => windows_sys::Win32::System::Memory::PAGE_NOACCESS,
        Access::Read => windows_sys::Win32::System::Memory::PAGE_READONLY,
        Access::ReadWrite => windows_sys::Win32::System::Memory::PAGE_READWRITE,
        Access::ReadExecute => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READ,
        Access::ReadWriteExecute => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
    }
}

pub fn access_of(protect: u32) -> Access {
    let base = protect & 0xff;
    match base {
        0x01 => Access::None,
        0x02 | 0x08 => Access::Read,
        0x04 => Access::ReadWrite,
        0x10 => Access::None,
        0x20 => Access::ReadExecute,
        0x40 => Access::ReadWriteExecute,
        0x80 => Access::ReadWrite,
        _ => Access::None,
    }
}

pub fn writable(protect: u32) -> bool {
    matches!(protect & 0xff, 0x04 | 0x08 | 0x40 | 0x80)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Free,
    Placeholder,
    View,
    Other,
}

#[derive(Clone, Copy, Debug)]
pub struct Piece {
    pub base: usize,
    pub size: usize,
    pub kind: Kind,
    pub prot: u32,
    pub allocation: usize,
}

impl Piece {
    pub fn end(&self) -> usize {
        self.base + self.size
    }
}

pub fn query(at: usize) -> Option<Piece> {
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let got = unsafe { VirtualQuery(at as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) };
    if got == 0 {
        return None;
    }
    let kind = match (info.State, info.Type) {
        (MEM_FREE, _) => Kind::Free,
        (MEM_RESERVE, _) => Kind::Placeholder,
        (MEM_COMMIT, MEM_MAPPED) => Kind::View,
        (MEM_COMMIT, MEM_PRIVATE) => Kind::Other,
        _ => Kind::Other,
    };
    // For a placeholder, `VirtualQuery` reports the queried page as `BaseAddress` and the
    // distance to the placeholder's end as `RegionSize`; `AllocationBase` is the placeholder's
    // real base. Views and other regions report their own base directly.
    let (base, size) = if kind == Kind::Placeholder && !info.AllocationBase.is_null() {
        let base = info.AllocationBase as usize;
        let end = (at & !(PAGE - 1)) + info.RegionSize;
        (base.min(at & !(PAGE - 1)), end.saturating_sub(base))
    } else {
        (info.BaseAddress as usize, info.RegionSize)
    };
    Some(Piece {
        base,
        size,
        kind,
        prot: info.Protect,
        allocation: info.AllocationBase as usize,
    })
}

/// The VirtualQuery regions covering `[at, end)`, clipped to the range.
pub fn pieces(at: usize, end: usize) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut cur = at;
    while cur < end {
        let Some(mut piece) = query(cur) else { break };
        let piece_end = piece.end().min(end);
        if piece_end <= cur {
            break;
        }
        if piece.base < cur {
            piece.size = piece_end - cur;
            piece.base = cur;
        } else {
            piece.size = piece_end - piece.base;
        }
        out.push(piece);
        cur = piece_end;
    }
    out
}

/// Creates a placeholder at `at` (64K-aligned) or anywhere (`at == 0`). `len` is a page multiple.
pub fn placeholder(at: usize, len: usize) -> Result<usize, Refused> {
    if len == 0 || !len.is_multiple_of(PAGE) {
        return Err(Refused::Asked);
    }
    if at != 0 && !at.is_multiple_of(GRAN) {
        return Err(Refused::Asked);
    }
    let got = unsafe {
        VirtualAlloc2(
            std::ptr::null_mut(),
            at as *const c_void,
            len,
            MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
            PAGE_NOACCESS,
            std::ptr::null_mut(),
            0,
        )
    };
    if got.is_null() {
        return Err(Refused::kernel());
    }
    Ok(got as usize)
}

/// Frees a whole placeholder piece.
pub fn free_piece(base: usize) -> bool {
    unsafe { VirtualFree(base as *mut c_void, 0, MEM_RELEASE) != 0 }
}

/// Splits the placeholder holding `at` so that `at` starts its own placeholder. No-op when `at`
/// already is a boundary (or not inside a placeholder).
pub fn split_placeholder(at: usize) -> Result<(), Refused> {
    let Some(piece) = query(at) else { return Err(Refused::kernel()) };
    if piece.kind != Kind::Placeholder {
        return if piece.base == at { Ok(()) } else { Err(Refused::Asked) };
    }
    if piece.base == at {
        return Ok(());
    }
    if at <= piece.base || at >= piece.end() || !at.is_multiple_of(PAGE) {
        return Err(Refused::Asked);
    }
    let ok = unsafe {
        VirtualFree(piece.base as *mut c_void, at - piece.base, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) != 0
    };
    if ok { Ok(()) } else { Err(Refused::kernel()) }
}

/// Coalescing is deliberately not done: `VirtualQuery` on a coalesced placeholder reports the
/// queried address as the region base instead of the placeholder's own base, which would make
/// later splits target the wrong range. Placeholders are left as separate pieces instead.
pub fn coalesce(_at: usize, _end: usize) {}

/// A pagefile-backed section of `len` bytes. Created executable so views can later move
/// between executable and non-executable protections (Windows refuses to upgrade a view mapped
/// without execute access).
pub fn anonymous_section(len: usize) -> Result<HANDLE, Refused> {
    use windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE;
    let handle = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_EXECUTE_READWRITE,
            (len >> 32) as u32,
            (len & 0xffff_ffff) as u32,
            std::ptr::null(),
        )
    };
    if handle.is_null() {
        Err(Refused::kernel())
    } else {
        Ok(handle)
    }
}

pub fn close_handle(handle: HANDLE) {
    unsafe { CloseHandle(handle) };
}

/// Maps a view of `section` over the placeholder at `at` (which must be a single placeholder of
/// exactly `len` bytes).
pub fn map_view(section: HANDLE, at: usize, offset: u64, len: usize, protect: u32) -> Result<(), Refused> {
    use windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE;
    // Views start fully executable-writable, then are narrowed: Windows refuses to upgrade a
    // view mapped without execute access to an executable protection later.
    let mut view = unsafe {
        MapViewOfFile3(
            section,
            std::ptr::null_mut(),
            at as *const c_void,
            offset,
            len,
            MEM_REPLACE_PLACEHOLDER,
            PAGE_EXECUTE_READWRITE,
            std::ptr::null_mut(),
            0,
        )
    };
    if view.Value.is_null() {
        // A section without execute access (a file opened for read/write only): map directly.
        view = unsafe {
            MapViewOfFile3(
                section,
                std::ptr::null_mut(),
                at as *const c_void,
                offset,
                len,
                MEM_REPLACE_PLACEHOLDER,
                protect,
                std::ptr::null_mut(),
                0,
            )
        };
        if view.Value.is_null() || view.Value as usize != at {
            return Err(Refused::kernel());
        }
        return Ok(());
    }
    if view.Value as usize != at {
        return Err(Refused::kernel());
    }
    if protect != PAGE_EXECUTE_READWRITE {
        let mut old = 0u32;
        let ok = unsafe { VirtualProtect(at as *const c_void, len, protect, &mut old) };
        if ok == 0 {
            let error = Refused::kernel();
            let _ = unmap_free(at);
            return Err(error);
        }
    }
    Ok(())
}

fn view_address(at: usize) -> MEMORY_MAPPED_VIEW_ADDRESS {
    MEMORY_MAPPED_VIEW_ADDRESS { Value: at as *mut c_void }
}

/// Unmaps the view at `at`, leaving a placeholder of the same size.
pub fn unmap_preserve(at: usize) -> Result<(), Refused> {
    let ok = unsafe { UnmapViewOfFile2(GetCurrentProcess(), view_address(at), MEM_PRESERVE_PLACEHOLDER) };
    if ok != 0 { Ok(()) } else { Err(Refused::kernel()) }
}

/// Unmaps the view at `at`, freeing the address range.
pub fn unmap_free(at: usize) -> Result<(), Refused> {
    let ok = unsafe { UnmapViewOfFile2(GetCurrentProcess(), view_address(at), 0) };
    if ok != 0 { Ok(()) } else { Err(Refused::kernel()) }
}

/// Changes the protection of `[at, at + len)`, which must lie inside one VirtualQuery region
/// (one view or one protection run).
pub fn protect_piece(at: usize, len: usize, protect: u32) -> Result<(), Refused> {
    let mut old = 0u32;
    let ok = unsafe { VirtualProtect(at as *const c_void, len, protect, &mut old) };
    if ok != 0 { Ok(()) } else { Err(Refused::kernel()) }
}

/// Changes the protection of every piece of `[at, end)`; reports the first error and the ranges
/// left unchanged.
pub fn protect_range(at: usize, end: usize, protect: u32) -> Result<(), (Refused, Vec<(std::ops::Range<usize>, u32)>)> {
    let mut first: Option<Refused> = None;
    let mut refused = Vec::new();
    for piece in pieces(at, end) {
        if piece.kind == Kind::Free {
            first.get_or_insert(Refused::Kernel(487));
            refused.push((piece.base..piece.end(), protect));
            continue;
        }
        if piece.kind == Kind::Placeholder {
            // Reserved pages have no protection to change; PAGE_NOACCESS is already their state.
            continue;
        }
        if let Err(error) = protect_piece(piece.base, piece.size, protect) {
            first.get_or_insert(error);
            refused.push((piece.base..piece.end(), protect));
        }
    }
    match first {
        None => Ok(()),
        Some(error) => Err((error, refused)),
    }
}

/// Finds a free 64K-aligned gap of `len` bytes within `[lowest, highest)` aligned to `align`.
pub fn find_free(lowest: usize, highest: usize, align: usize, len: usize) -> Option<usize> {
    let align = align.max(GRAN).next_power_of_two();
    let mut at = lowest.checked_next_multiple_of(align)?;
    while at.checked_add(len)? <= highest {
        let piece = query(at)?;
        if piece.kind == Kind::Free {
            let end = piece.end();
            if end >= at + len {
                return Some(at);
            }
            at = end.checked_next_multiple_of(align)?;
        } else {
            let end = piece.end();
            at = end.checked_next_multiple_of(align)?;
        }
    }
    None
}

