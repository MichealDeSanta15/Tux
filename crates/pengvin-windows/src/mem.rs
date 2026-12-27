//! The title's memory on Windows: the same table, stores and dirty tracking API as
//! `pengvin-linux::mem`, built over Win32 placeholders and section views.

use std::fmt;
use std::io;
use std::ops::Range;
use std::ptr::NonNull;

pub mod dirty;
pub mod far;
mod bits;
mod host;
mod large;
mod mapping;
mod os;
mod own;
mod read;
mod table;

pub use host::{
    HostRun, host_gap, host_run, host_segment, kernel_access, next_host_segment, protect_host,
    touch_own_code,
};
pub use large::{Large, make_large};
pub use mapping::Mapping;
pub use own::{copy_from, copy_to};
pub(crate) use read::title;
pub use read::{Unmapped, read, read_rows32, read_slots32, read_words, readable, shown, shown_any, shown_runs};
pub use table::{
    Access, Anonymous, Around, Claim, Info, Kind, Owner, PAGE, Pages, Pin, Place, Refused, Released, Reservation, Row,
    SPACE, Source, State, Store, Table, around, claim, close, commit, decommit, hold,
    holds, map, map_unpublished, next_reservation, page_back, page_gone, pin, protect,
    publish, query, ram, release, reservation, reserve, rows, showing, shown_bytes, store,
    transact, unmap, window, with_table_held,
};

pub use crate::sys::page_size;

/// Linux-style protection bits used by the few callers that speak `PROT_*`.
pub const PROT_NONE: i32 = 0;
pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;

fn win_prot(bits: i32) -> u32 {
    match (
        bits & PROT_READ != 0,
        bits & PROT_WRITE != 0,
        bits & PROT_EXEC != 0,
    ) {
        (false, false, false) => windows_sys::Win32::System::Memory::PAGE_NOACCESS,
        (_, false, false) => windows_sys::Win32::System::Memory::PAGE_READONLY,
        (_, true, false) => windows_sys::Win32::System::Memory::PAGE_READWRITE,
        (_, false, true) => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READ,
        (_, true, true) => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
    }
}

pub fn most_maps() -> Option<u64> {
    None
}

pub fn maps_full() -> Option<u64> {
    None
}

/// The whole machine's available physical memory.
pub fn machine_available() -> usize {
    crate::sys::memory_status().1
}

/// Moves `[from, from + len)` over `to`; Windows has no `mremap`, so nothing is moved.
pub(crate) fn move_mapping(_from: usize, _to: usize, _len: usize, _step: usize) -> usize {
    0
}

pub fn before_limit() -> Option<u64> {
    None
}

pub fn lower_limit(_bytes: u64) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

pub fn unused() -> usize {
    crate::sys::memory_status().1
}

pub fn available() -> usize {
    crate::sys::memory_status().1
}

pub fn total() -> usize {
    crate::sys::memory_status().0
}

pub fn kept_free() -> usize {
    (total() / 8 * 3).clamp(4 << 30, 8 << 30)
}

/// One mapping as Windows' `VirtualQuery` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelMapping {
    pub range: Range<usize>,
    /// `PROT_*` bits.
    pub prot: i32,
    /// Mapped shared, not private.
    pub shared: bool,
    /// The inode of the file behind it; 0 for anonymous memory.
    pub inode: u64,
}

impl KernelMapping {
    pub fn access(&self) -> Access {
        host::access_of(self.prot)
    }
}

fn win_bits(protect: u32) -> i32 {
    let access = os::access_of(protect);
    match access {
        Access::None => PROT_NONE,
        Access::Read => PROT_READ,
        Access::ReadWrite => PROT_READ | PROT_WRITE,
        Access::ReadExecute => PROT_READ | PROT_EXEC,
        Access::ReadWriteExecute => PROT_READ | PROT_WRITE | PROT_EXEC,
    }
}

fn mapping_from(at: usize) -> Option<KernelMapping> {
    let piece = os::query(at)?;
    if piece.kind == os::Kind::Free {
        return None;
    }
    Some(KernelMapping {
        range: piece.base..piece.end(),
        prot: if piece.kind == os::Kind::Placeholder { PROT_NONE } else { win_bits(piece.prot) },
        shared: false,
        inode: 0,
    })
}

/// The mapping holding `at`, whoever made it.
pub fn mapping_at(at: usize) -> Option<KernelMapping> {
    mapping_from(at).filter(|mapping| mapping.range.start <= at)
}

/// The first kernel mapping that starts after `at`.
pub fn next_mapping(at: usize) -> Option<KernelMapping> {
    let mut from = at;
    loop {
        let mapping = mapping_from(from)?;
        if mapping.range.start > at {
            return Some(mapping);
        }
        from = mapping.range.end;
    }
}

fn protections(pages: &Range<usize>) -> io::Result<Vec<(Range<usize>, i32)>> {
    let mut out = Vec::new();
    for piece in os::pieces(pages.start, pages.end) {
        if piece.kind == os::Kind::Free {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{:#x} is not mapped", piece.base),
            ));
        }
        let prot = if piece.kind == os::Kind::Placeholder { PROT_NONE } else { win_bits(piece.prot) };
        out.push((piece.base..piece.end(), prot));
    }
    if out.is_empty() && !pages.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "not mapped"));
    }
    Ok(out)
}

/// The kernel's protection (`PROT_*` bits) of every part of `pages`, whole pages, in order; an
/// error when a page there is not mapped.
pub fn kernel_protections(pages: &Range<usize>) -> io::Result<Vec<(Range<usize>, i32)>> {
    protections(pages)
}

fn set_protection(range: &Range<usize>, prot: i32) -> io::Result<()> {
    if range.is_empty() {
        return Ok(());
    }
    os::protect_range(range.start, range.end, win_prot(prot))
        .map_err(|(error, _)| io::Error::from_raw_os_error(error.errno()))
}

pub type Left = Vec<(Range<usize>, i32)>;

pub fn reprotect(parts: &[(Range<usize>, i32)]) -> Result<(), (io::Error, Left)> {
    let mut first = None;
    let mut refused = Vec::new();
    for (range, prot) in parts {
        if let Err(error) = set_protection(range, *prot) {
            first.get_or_insert(error);
            refused.push((range.clone(), *prot));
        }
    }
    first.map_or(Ok(()), |error| Err((error, refused)))
}

#[derive(Debug)]
pub struct PatchError {
    pub source: io::Error,
    pub written: bool,
    pub left: Left,
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.source)?;
        if self.written {
            f.write_str(", after the bytes went in")?;
        }
        for (range, _) in &self.left {
            write!(f, "; {:#x}..{:#x} left writable", range.start, range.end)?;
        }
        Ok(())
    }
}

impl std::error::Error for PatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// # Safety
/// No other reference to those bytes may be in use while `f` runs, other than the code that
/// executes from them; what `f` writes is what the program will find there.
pub unsafe fn patch<R>(at: usize, len: usize, f: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
    // SAFETY: as this function's contract.
    unsafe { patch_reporting(at, len, f) }.map_err(|error| error.source)
}

/// # Safety
/// As [`patch`].
pub unsafe fn patch_reporting<R>(at: usize, len: usize, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, PatchError> {
    let refused = |source| PatchError {
        source,
        written: false,
        left: Vec::new(),
    };
    if len == 0 {
        // SAFETY: an empty slice at any non-null address.
        return Ok(f(unsafe { std::slice::from_raw_parts_mut(std::ptr::NonNull::dangling().as_ptr(), 0) }));
    }
    let page = page_size();
    let end = at.checked_add(len).ok_or_else(|| refused(io::Error::from(io::ErrorKind::InvalidInput)))?;
    let pages = (at & !(page - 1))..end.div_ceil(page) * page;
    let before = protections(&pages).map_err(refused)?;
    let writable: Vec<(Range<usize>, i32)> = before
        .iter()
        .map(|(range, p)| (range.clone(), p | PROT_READ | PROT_WRITE))
        .collect();
    if let Err((source, _)) = reprotect(&writable) {
        let left = reprotect(&before).err().map(|(_, left)| left).unwrap_or_default();
        return Err(PatchError {
            source,
            written: false,
            left,
        });
    }
    // SAFETY: the range is mapped and now readable and writable; the caller owns its bytes.
    let out = f(unsafe { std::slice::from_raw_parts_mut(at as *mut u8, len) });
    reprotect(&before).map_err(|(source, left)| PatchError {
        source,
        written: true,
        left,
    })?;
    Ok(out)
}

pub fn code(bytes: &[u8]) -> io::Result<NonNull<u8>> {
    code_with_data(bytes, 0).map(|(code, _)| code)
}

pub fn code_with_data(bytes: &[u8], data: usize) -> io::Result<(NonNull<u8>, NonNull<u8>)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    if bytes.is_empty() {
        return Err(invalid());
    }
    let page = page_size();
    let code_len = bytes.len().next_multiple_of(page);
    let total = code_len.checked_add(data.next_multiple_of(page)).ok_or_else(invalid)?;
    let mut mapping = Mapping::anonymous(total, Access::ReadWrite)?;
    mapping.as_mut_slice().ok_or_else(invalid)?[..bytes.len()].copy_from_slice(bytes);
    mapping.protect(0..code_len, Access::ReadExecute)?;
    // The code lives for the process: never unmapped.
    let code = std::mem::ManuallyDrop::new(mapping).addr();
    Ok((
        NonNull::new(code as *mut u8).ok_or_else(invalid)?,
        NonNull::new((code + code_len) as *mut u8).ok_or_else(invalid)?,
    ))
}

const REACH: usize = 1 << 31;
const NEAR_ALIGN: usize = 64 << 10;

pub fn near(range: Range<usize>, len: usize) -> io::Result<NonNull<u8>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let len = len
        .checked_next_multiple_of(PAGE)
        .filter(|&len| len > 0 && range.start <= range.end)
        .ok_or_else(invalid)?;
    let lowest = range.end.saturating_sub(REACH).max(NEAR_ALIGN);
    let highest = range.start.checked_add(REACH).ok_or_else(invalid)?;
    let refused = |refused: Refused| io::Error::from_raw_os_error(refused.errno());
    let base = reserve(Place::Within { lowest, highest }, len, NEAR_ALIGN, Owner::Ours).map_err(refused)?;
    if let Err(error) = commit(base, len, Access::ReadWrite) {
        let _ = release(base);
        return Err(refused(error));
    }
    NonNull::new(base as *mut u8).ok_or_else(invalid)
}

/// Closes `len` bytes of a [`near`] mapping from `at` (whole pages) as code.
pub fn seal(at: NonNull<u8>, len: usize) -> io::Result<()> {
    protect(at.as_ptr() as usize, len, Access::ReadExecute)
        .map(|_| ())
        .map_err(|refused| io::Error::from_raw_os_error(refused.errno()))
}

/// Gives a [`near`] mapping back.
pub fn unmap_near(at: NonNull<u8>) {
    let _ = release(at.as_ptr() as usize);
}
