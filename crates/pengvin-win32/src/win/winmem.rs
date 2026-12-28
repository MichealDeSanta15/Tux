//! The Win32 memory API over the host's title-memory table.
//!
//! The title's address space is modelled by [`pengvin_linux::mem`] (the Windows memory table):
//! reservations, commits, placeholders and store views all live there. This module is the Win32
//! surface over that table that the HLE layers and `um.rs` call (`VirtualAlloc2`, `VirtualAlloc`,
//! `VirtualFree`, `VirtualProtect`, `VirtualQuery`, `VirtualQueryEx`), with the same semantics as
//! the Linux-side implementation in `winmem.rs`. Host heap helpers (`heap_alloc`, CoTaskMem) stay
//! on the real OS.
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use std::ffi::c_void;
use std::ops::Range;

use pengvin_linux::mem::{self, Access, Owner, PAGE, Place, Refused, State, Table};

use crate::watch;

pub use windows_sys::Win32::System::Memory::{
    MEM_ADDRESS_REQUIREMENTS, MEM_EXTENDED_PARAMETER, MEMORY_BASIC_INFORMATION,
};

pub const GRANULARITY: usize = 64 << 10;

pub(crate) const NOTE_PLACEHOLDER: u64 = 1;
pub(crate) const NOTE_FREE: u64 = 2;
pub(crate) const NOTE_WATCHED: u64 = 4;
const NOTE_ORIGIN_SHIFT: u32 = 8;

const USER_END: usize = 1 << 47;

fn free_placeholder(note: u64) -> bool {
    note & (NOTE_PLACEHOLDER | NOTE_FREE) == NOTE_PLACEHOLDER | NOTE_FREE
}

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

fn set_errno(code: i32) {
    crate::thread::set_last_error(code.max(0) as u32);
}

fn errno() -> i32 {
    crate::thread::get_last_error() as i32
}

fn taken<T>(result: Result<T, Refused>) -> Option<T> {
    result.map_err(|refused| set_errno(refused.errno())).ok()
}

/// Runs a call with the thread's last error cleared; if it is `refused` and nothing in it set an
/// error (no failing system call, no more fitting code set on the way), sets
/// `ERROR_INVALID_PARAMETER`, so a caller logging [`std::io::Error::last_os_error`] after a refusal
/// reads why, not a stale error.
fn explained<T>(refused: impl Fn(&T) -> bool, call: impl FnOnce() -> T) -> T {
    set_errno(0);
    let got = call();
    if refused(&got) && errno() == 0 {
        set_errno(87);
    }
    got
}

fn whole_pages(at: usize, len: usize) -> Result<Range<usize>, Refused> {
    let end = at
        .checked_add(len)
        .and_then(|end| end.checked_next_multiple_of(PAGE))
        .filter(|_| len > 0)
        .ok_or(Refused::Asked)?;
    Ok(at - at % PAGE..end)
}

fn reserve(place: Place, len: usize, align: usize, note: u64) -> Option<usize> {
    let len = len
        .checked_next_multiple_of(GRANULARITY)
        .filter(|&len| len != 0);
    taken(len.ok_or(Refused::Asked).and_then(|len| {
        mem::transact(|table| table.reserve(place, len, align.max(GRANULARITY), Owner::Title, note))
    }))
}

fn commit(at: usize, len: usize, access: Access) -> bool {
    taken(mem::transact(|table| {
        let range = whole_pages(at, len)?;
        let reservation = table.reservation(range.start).ok_or(Refused::NotReserved)?;
        if range.end <= reservation.range.end
            && free_placeholder(reservation.shell)
            && table.over(range).iter().any(|row| !row.source.shown())
        {
            return Err(Refused::Shape);
        }
        table.commit(at, len, access)
    }))
    .is_some()
}

fn decommit(at: usize, len: usize) -> bool {
    taken(mem::transact(|table| {
        let reservation = table.reservation(at).ok_or(Refused::NotReserved)?;
        if free_placeholder(reservation.shell) {
            return Err(Refused::Shape);
        }
        table.decommit(at, len)
    }))
    .is_some()
}

fn placeholder_over(table: &Table, at: usize, len: usize) -> Result<(Range<usize>, u64), Refused> {
    let end = at
        .checked_add(len)
        .filter(|_| len != 0)
        .ok_or(Refused::Asked)?;
    let reservation = table.reservation(at).ok_or(Refused::NotReserved)?;
    if end > reservation.range.end {
        return Err(Refused::NotReserved);
    }
    if reservation.shell & NOTE_PLACEHOLDER == 0 {
        return Err(Refused::Shape);
    }
    Ok((reservation.range, reservation.shell))
}

fn preserve(at: usize, len: usize) -> bool {
    taken(mem::transact(|table| {
        if !at.is_multiple_of(GRANULARITY) || !len.is_multiple_of(GRANULARITY) {
            return Err(Refused::Asked);
        }
        let (held, note) = placeholder_over(table, at, len)?;
        let whole = held == (at..at + len);
        if note & NOTE_FREE != 0 {
            return if whole {
                Err(Refused::Shape)
            } else {
                table.split(at..at + len)
            };
        }
        if !whole {
            return Err(Refused::Shape);
        }
        let rows = table.over(held);
        if rows.iter().any(|row| row.source.shown()) {
            return Err(Refused::Stores);
        }
        if rows.iter().any(|row| row.state == State::Committed) {
            table.decommit(at, len)?;
        }
        table.mark(at, note | NOTE_FREE)
    }))
    .is_some()
}

fn coalesce(at: usize, len: usize) -> bool {
    taken(mem::transact(|table| {
        let end = at.checked_add(len).ok_or(Refused::Asked)?;
        let first = table.reservation(at).filter(|first| first.range.start == at);
        if !first.is_some_and(|first| free_placeholder(first.shell)) {
            return Err(Refused::Shape);
        }
        table.join(at..end)
    }))
    .is_some()
}

fn replace(at: usize, len: usize, committed: Option<Access>) -> bool {
    taken(mem::transact(|table| {
        let (held, note) = placeholder_over(table, at, len)?;
        if held != (at..at + len) || note & NOTE_FREE == 0 {
            return Err(Refused::Shape);
        }
        if table.over(held).iter().any(|row| row.state == State::Committed) {
            return Err(Refused::Shape);
        }
        if let Some(access) = committed {
            table.commit(at, len, access)?;
        }
        table.mark(at, note & !NOTE_FREE)
    }))
    .is_some()
}

fn release(base: usize) -> bool {
    taken(mem::release(base)).is_some()
}

/// # Safety
///
/// None needed; `unsafe` only to match `windows-sys`, whose callers wrap it in `unsafe {}`.
pub unsafe fn GetCurrentProcess() -> HANDLE {
    usize::MAX as HANDLE
}

fn is_current(process: HANDLE) -> bool {
    process.is_null() || process as usize == usize::MAX
}

/// `PAGE_NOCACHE` and `PAGE_WRITECOMBINE` are dropped, as Wine does; `PAGE_GUARD` stays refused.
fn protection(page: PAGE_PROTECTION_FLAGS) -> Option<Access> {
    access_of(page & !(PAGE_NOCACHE | PAGE_WRITECOMBINE))
}

/// Both are no-ops: `MEM_RESET` only allows dropping contents, so keeping them is legal and
/// `MEM_RESET_UNDO` honestly succeeds; a range over the allocation's end fails (`ERROR_INVALID_ADDRESS`).
fn reset(at: usize, size: usize) -> *mut c_void {
    let page = at - at % PAGE;
    let inside = at
        .checked_add(size)
        .and_then(|end| end.checked_next_multiple_of(PAGE))
        .zip(mem::reservation(at))
        .is_some_and(|(end, held)| end <= held.range.end);
    if inside {
        page as *mut c_void
    } else {
        std::ptr::null_mut()
    }
}

/// # Safety
///
/// `params` points to `count` readable parameters (or `count` is 0), and an address-requirements
/// parameter's `Pointer` to a readable [`MEM_ADDRESS_REQUIREMENTS`].
unsafe fn placement(params: *const MEM_EXTENDED_PARAMETER, count: u32) -> Option<(Place, usize)> {
    if count == 0 {
        return Some((Place::Anywhere, GRANULARITY));
    }
    if params.is_null() {
        return None;
    }
    // SAFETY: the caller's promise.
    let params = unsafe { std::slice::from_raw_parts(params, count as usize) };
    let mut place = Place::Anywhere;
    let mut align = GRANULARITY;
    for param in params {
        let kind = (param.Anonymous1._bitfield & 0xff) as MEM_EXTENDED_PARAMETER_TYPE;
        if kind != MemExtendedParameterAddressRequirements || !matches!(place, Place::Anywhere) {
            return None;
        }
        // SAFETY: every field of the union is plain data of pointer size.
        let req = unsafe { param.Anonymous2.Pointer } as *const MEM_ADDRESS_REQUIREMENTS;
        if req.is_null() {
            return None;
        }
        // SAFETY: the caller's promise.
        let req = unsafe { *req };
        let lowest = req.LowestStartingAddress as usize;
        let highest = match req.HighestEndingAddress as usize {
            0 => USER_END,
            end => end.checked_add(1)?,
        };
        if lowest >= highest {
            return None;
        }
        place = Place::Within { lowest, highest };
        align = req.Alignment.max(GRANULARITY);
    }
    Some((place, align))
}

/// # Safety
///
/// `extendedparameters` points to `parametercount` readable parameters, and committing or reserving
/// over `baseaddress` must not pull memory from under live Rust references.
pub unsafe fn VirtualAlloc2(
    process: HANDLE,
    baseaddress: *const c_void,
    size: usize,
    allocationtype: VIRTUAL_ALLOCATION_TYPE,
    pageprotection: u32,
    extendedparameters: *mut MEM_EXTENDED_PARAMETER,
    parametercount: u32,
) -> *mut c_void {
    let got = explained(
        |got: &*mut c_void| got.is_null(),
        // SAFETY: the caller's promise.
        || unsafe {
            alloc2(
                process,
                baseaddress,
                size,
                allocationtype,
                pageprotection,
                extendedparameters,
                parametercount,
            )
        },
    );
    if got.is_null() {
        tracing::warn!(
            address = format_args!("{baseaddress:p}"),
            size = format_args!("{size:#x}"),
            kind = format_args!("{allocationtype:#x}"),
            protect = format_args!("{pageprotection:#x}"),
            params = parametercount,
            "winmem: VirtualAlloc2 refused"
        );
    }
    {
        let at = got as usize;
        let huge = size >= (1usize << 30) || (allocationtype & (MEM_REPLACE_PLACEHOLDER | MEM_RESERVE_PLACEHOLDER)) != 0;
        let near = (0x8_0000_0000usize..0x9_0000_0000usize).contains(&at)
            || (0x8_0000_0000usize..0x9_0000_0000usize).contains(&(baseaddress as usize))
            || (0x40_0000usize..0x100_0000usize).contains(&at)
            || (0x40_0000usize..0x100_0000usize).contains(&(baseaddress as usize));
        if huge || near {
            tracing::info!(
                target: "winmem_trace",
                base = format_args!("{baseaddress:p}"),
                size = format_args!("{size:#x}"),
                kind = format_args!("{allocationtype:#x}"),
                protect = format_args!("{pageprotection:#x}"),
                at = format_args!("{got:p}"),
                "VirtualAlloc2"
            );
        }
    }
    got
}

/// # Safety
///
/// As [`VirtualAlloc2`].
unsafe fn alloc2(
    process: HANDLE,
    baseaddress: *const c_void,
    size: usize,
    allocationtype: VIRTUAL_ALLOCATION_TYPE,
    pageprotection: u32,
    extendedparameters: *mut MEM_EXTENDED_PARAMETER,
    parametercount: u32,
) -> *mut c_void {
    let null = std::ptr::null_mut();
    // Only a placement hint: where a reservation goes is the table's choice here.
    let allocationtype = allocationtype & !MEM_TOP_DOWN;
    if allocationtype == MEM_RESET || allocationtype == MEM_RESET_UNDO {
        if !is_current(process) || baseaddress.is_null() || size == 0 || parametercount != 0 {
            return null;
        }
        return reset(baseaddress as usize, size);
    }
    let reserve = allocationtype & MEM_RESERVE != 0;
    let commit = allocationtype & MEM_COMMIT != 0;
    let placeholder = allocationtype & MEM_RESERVE_PLACEHOLDER != 0;
    let replace = allocationtype & MEM_REPLACE_PLACEHOLDER != 0;
    let watch = allocationtype & MEM_WRITE_WATCH != 0;
    if !is_current(process)
        || allocationtype
            & !(MEM_RESERVE
                | MEM_COMMIT
                | MEM_RESERVE_PLACEHOLDER
                | MEM_REPLACE_PLACEHOLDER
                | MEM_WRITE_WATCH)
            != 0
        || (watch && !reserve)
        // Write watch over placeholders: no caller asks; not modelled.
        || (watch && (placeholder || replace))
        || !(reserve || commit)
        || size == 0
        || size > USER_END
    {
        return null;
    }
    let Some(prot) = protection(pageprotection) else {
        return null;
    };
    let base = baseaddress as usize;
    if placeholder && (!reserve || commit || replace || pageprotection != PAGE_NOACCESS) {
        return null;
    }
    if replace {
        if !reserve || base == 0 || parametercount != 0 {
            return null;
        }
        return if self::replace(base, size, commit.then_some(prot)) {
            baseaddress as *mut c_void
        } else {
            null
        };
    }
    if base == 0 || reserve {
        let (place, align, len) = if base == 0 {
            // SAFETY: the caller's promise.
            match unsafe { placement(extendedparameters, parametercount) } {
                Some((place, align)) => (place, align, size),
                None => return null,
            }
        } else {
            if parametercount != 0 {
                return null;
            }
            let start = base - base % GRANULARITY;
            let Some(end) = base.checked_add(size) else {
                return null;
            };
            (Place::At(start), GRANULARITY, end - start)
        };
        let note = if placeholder {
            static ORIGINS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let origin = ORIGINS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            NOTE_PLACEHOLDER | NOTE_FREE | origin << NOTE_ORIGIN_SHIFT
        } else if watch {
            NOTE_WATCHED
        } else {
            0
        };
        let Some(start) = self::reserve(place, len, align, note) else {
            return null;
        };
        if commit && !self::commit(start, len, prot) {
            let why = errno();
            release(start);
            set_errno(why);
            return null;
        }
        if watch && let Some(held) = mem::reservation(start) {
            watch::reserved(held.range.start, held.range.end);
        }
        return start as *mut c_void;
    }
    if parametercount != 0 || !self::commit(base, size, prot) {
        return null;
    }
    (base - base % PAGE) as *mut c_void
}

/// # Safety
///
/// As [`VirtualAlloc2`].
pub unsafe extern "win64" fn VirtualAlloc(
    lpaddress: *const c_void,
    dwsize: usize,
    flallocationtype: VIRTUAL_ALLOCATION_TYPE,
    flprotect: PAGE_PROTECTION_FLAGS,
) -> *mut c_void {
    // SAFETY: no extended parameters; the rest is the caller's promise.
    unsafe {
        VirtualAlloc2(
            std::ptr::null_mut(),
            lpaddress,
            dwsize,
            flallocationtype,
            flprotect,
            std::ptr::null_mut(),
            0,
        )
    }
}

/// # Safety
///
/// Nothing may still use the memory given back.
pub unsafe extern "win64" fn VirtualFree(
    lpaddress: *mut c_void,
    dwsize: usize,
    dwfreetype: VIRTUAL_FREE_TYPE,
) -> BOOL {
    const PRESERVE: VIRTUAL_FREE_TYPE = MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER;
    const COALESCE: VIRTUAL_FREE_TYPE = MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS;
    let at = lpaddress as usize;
    let ok = explained(
        |ok| !ok,
        || match dwfreetype {
            MEM_RELEASE => dwsize == 0 && release(at),
            MEM_DECOMMIT => {
                let len = if dwsize == 0 {
                    match mem::reservation(at) {
                        Some(held) => held.range.end - at,
                        None => return false,
                    }
                } else {
                    dwsize
                };
                decommit(at, len)
            }
            PRESERVE => dwsize != 0 && preserve(at, dwsize),
            COALESCE => dwsize != 0 && coalesce(at, dwsize),
            _ => false,
        },
    );
    {
        let near = (0x8_0000_0000usize..0x9_0000_0000usize).contains(&at)
            || dwsize >= (1usize << 30)
            || (dwfreetype & (MEM_PRESERVE_PLACEHOLDER | MEM_COALESCE_PLACEHOLDERS)) != 0
            || at < 0x100_0000;
        if near {
            tracing::info!(
                target: "winmem_trace",
                at = format_args!("{at:#x}"),
                size = format_args!("{dwsize:#x}"),
                kind = format_args!("{dwfreetype:#x}"),
                ok,
                "VirtualFree"
            );
        }
    }
    ok as BOOL
}

/// # Safety
///
/// `lpfloldprotect` is writable, and no live Rust reference may rely on the access taken away.
pub unsafe extern "win64" fn VirtualProtect(
    lpaddress: *const c_void,
    dwsize: usize,
    flnewprotect: PAGE_PROTECTION_FLAGS,
    lpfloldprotect: *mut PAGE_PROTECTION_FLAGS,
) -> BOOL {
    let old = explained(Option::is_none, || {
        if lpfloldprotect.is_null() {
            return None;
        }
        let (at, access) = (lpaddress as usize, protection(flnewprotect)?);
        taken(match mem::protect(at, dwsize, access) {
            // Our DLLs are code and tables of the host's images.
            Err(Refused::NotReserved) => match mem::protect_host(at, dwsize, access) {
                Err(Refused::NotReserved) => {
                    // Not the title's memory and not one of our host segments: real OS memory.
                    let mut old = 0u32;
                    // SAFETY: the caller's promise; the OS checks the range and writes `old`.
                    let ok = unsafe {
                        windows_sys::Win32::System::Memory::VirtualProtect(
                            lpaddress,
                            dwsize,
                            flnewprotect,
                            &mut old,
                        )
                    };
                    if ok == 0 {
                        Err(Refused::Kernel(errno()))
                    } else {
                        access_of(old).ok_or(Refused::Asked)
                    }
                }
                answer => answer,
            },
            answer => answer,
        })
    });
    let Some(old) = old else {
        return 0;
    };
    // SAFETY: the caller's promise.
    unsafe { lpfloldprotect.write(protection_of(old)) };
    1
}

/// Who a region [`describe_all`] answers for belongs to.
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

/// Asks the kernel what lives at `at`, for memory the table does not hold.
fn kernel_query(at: usize) -> Option<MEMORY_BASIC_INFORMATION> {
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid writable output buffer of the right length.
    let wrote = unsafe {
        windows_sys::Win32::System::Memory::VirtualQuery(
            at as *const c_void,
            &mut info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    (wrote != 0).then_some(info)
}

fn holder_of_kernel(info: &MEMORY_BASIC_INFORMATION) -> Holder {
    if info.State == MEM_FREE {
        Holder::Free
    } else if info.Type == MEM_IMAGE {
        Holder::Image
    } else {
        Holder::Host
    }
}

/// What the title's `VirtualQuery` answers for `at`, below `USER_END`.
fn describe(at: usize) -> (MEMORY_BASIC_INFORMATION, Holder) {
    let page = at - at % PAGE;
    match mem::query(at) {
        Some(info) => (
            MEMORY_BASIC_INFORMATION {
                BaseAddress: page as *mut c_void,
                AllocationBase: info.reservation.range.start as *mut c_void,
                // An image's is PAGE_EXECUTE_WRITECOPY whatever its sections have, as Wine reports.
                AllocationProtect: if info.reservation.owner != Owner::Title {
                    PAGE_EXECUTE_WRITECOPY
                } else {
                    PAGE_NOACCESS
                },
                RegionSize: info.run.end - page,
                State: match info.state {
                    State::Committed => MEM_COMMIT,
                    State::Reserved => MEM_RESERVE,
                },
                Protect: match info.state {
                    State::Committed => protection_of(info.access),
                    State::Reserved => 0,
                },
                Type: if info.reservation.owner != Owner::Title {
                    MEM_IMAGE
                } else {
                    MEM_PRIVATE
                },
                ..Default::default()
            },
            match info.reservation.owner {
                Owner::Title => Holder::Title,
                Owner::Image => Holder::Image,
                Owner::Ours => Holder::Host,
            },
        ),
        None => match mem::host_run(at) {
            // Our DLLs are code and tables of the host's images.
            Some(host) => (
                MEMORY_BASIC_INFORMATION {
                    BaseAddress: page as *mut c_void,
                    AllocationBase: host.image.start as *mut c_void,
                    AllocationProtect: PAGE_EXECUTE_WRITECOPY,
                    RegionSize: host.run.end - page,
                    State: MEM_COMMIT,
                    Protect: protection_of(host.access),
                    Type: MEM_IMAGE,
                    ..Default::default()
                },
                Holder::Image,
            ),
            None => match kernel_query(at) {
                Some(real) if real.State != MEM_FREE => {
                    let holder = holder_of_kernel(&real);
                    (real, holder)
                }
                _ => (
                    MEMORY_BASIC_INFORMATION {
                        BaseAddress: page as *mut c_void,
                        RegionSize: [mem::next_reservation(at), mem::next_host_segment(at)]
                            .into_iter()
                            .flatten()
                            .fold(USER_END, usize::min)
                            .saturating_sub(page),
                        State: MEM_FREE,
                        Protect: PAGE_NOACCESS,
                        ..Default::default()
                    },
                    Holder::Free,
                ),
            },
        },
    }
}

/// `VirtualQuery` over the whole process: the title's memory as [`VirtualQuery`] answers it, and
/// every other mapping the kernel has as Windows shows it. `None` past user space.
pub fn describe_all(at: usize) -> Option<(MEMORY_BASIC_INFORMATION, Holder)> {
    if at >= USER_END {
        return None;
    }
    let (info, holder) = describe(at);
    if holder != Holder::Free {
        return Some((info, holder));
    }
    match kernel_query(at) {
        Some(real) => {
            let holder = holder_of_kernel(&real);
            Some((real, holder))
        }
        None => Some((info, Holder::Free)),
    }
}

/// # Safety
///
/// `lpbuffer` is writable for `dwlength` bytes.
pub unsafe extern "win64" fn VirtualQuery(
    lpaddress: *const c_void,
    lpbuffer: *mut MEMORY_BASIC_INFORMATION,
    dwlength: usize,
) -> usize {
    let at = lpaddress as usize;
    if lpbuffer.is_null() || dwlength < size_of::<MEMORY_BASIC_INFORMATION>() || at >= USER_END {
        set_errno(87);
        return 0;
    }
    let (info, _) = describe(at);
    // SAFETY: the caller's promise; the length was checked above.
    unsafe { lpbuffer.write(info) };
    size_of::<MEMORY_BASIC_INFORMATION>()
}

/// Query another process's (or this process's) virtual memory information.
///
/// # Safety
///
/// As Win32 `VirtualQueryEx`: the process handle is valid or a pseudo handle, and `lpbuffer` is
/// null or writable for `dwlength` bytes.
pub unsafe extern "win64" fn VirtualQueryEx(
    hProcess: HANDLE,
    lpAddress: *const c_void,
    lpBuffer: *mut MEMORY_BASIC_INFORMATION,
    dwLength: usize,
) -> usize {
    let error = if hProcess as usize != usize::MAX {
        6u32 // ERROR_INVALID_HANDLE
    } else if dwLength < size_of::<MEMORY_BASIC_INFORMATION>() {
        24u32 // ERROR_BAD_LENGTH
    } else if lpBuffer.is_null() {
        998u32 // ERROR_NOACCESS
    } else if lpAddress as usize >= USER_END {
        87u32 // ERROR_INVALID_PARAMETER
    } else {
        // SAFETY: the caller's promise; the checks above are `VirtualQuery`'s refusals.
        return unsafe { VirtualQuery(lpAddress, lpBuffer, dwLength) };
    };
    crate::thread::set_last_error(error);
    0
}

/// `HeapAlloc(GetProcessHeap(), flags, bytes)`.
pub fn heap_alloc(flags: u32, bytes: usize) -> *mut c_void {
    // SAFETY: both calls take plain values.
    unsafe {
        let heap = windows_sys::Win32::System::Memory::GetProcessHeap();
        windows_sys::Win32::System::Memory::HeapAlloc(heap, flags, bytes)
    }
}

/// `HeapFree(GetProcessHeap(), 0, pointer)`.
pub fn heap_free(pointer: *mut c_void) -> i32 {
    // SAFETY: the pointer came from `heap_alloc`.
    unsafe {
        let heap = windows_sys::Win32::System::Memory::GetProcessHeap();
        windows_sys::Win32::System::Memory::HeapFree(heap, 0, pointer)
    }
}

/// `HeapSize(GetProcessHeap(), 0, pointer)`.
pub fn heap_size(pointer: *const c_void) -> usize {
    // SAFETY: the pointer came from this process heap.
    unsafe {
        let heap = windows_sys::Win32::System::Memory::GetProcessHeap();
        windows_sys::Win32::System::Memory::HeapSize(heap, 0, pointer)
    }
}

/// `HeapReAlloc(GetProcessHeap(), flags, pointer, bytes)`.
pub fn heap_realloc(flags: u32, pointer: *const c_void, bytes: usize) -> *mut c_void {
    // SAFETY: the pointer came from this process heap.
    unsafe {
        let heap = windows_sys::Win32::System::Memory::GetProcessHeap();
        windows_sys::Win32::System::Memory::HeapReAlloc(heap, flags, pointer, bytes)
    }
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemAlloc(size: usize) -> *mut c_void;
    fn CoTaskMemFree(pointer: *mut c_void);
}

/// Zeroed memory from the COM task allocator (`CoTaskMemAlloc`), as COM strings and formats use.
pub fn co_task_alloc_zeroed(size: usize) -> *mut u8 {
    let size = size.max(1);
    // SAFETY: a plain size argument.
    let pointer = unsafe { CoTaskMemAlloc(size) };
    if !pointer.is_null() {
        // SAFETY: the allocation holds `size` bytes.
        unsafe { std::ptr::write_bytes(pointer.cast::<u8>(), 0, size) };
    }
    pointer.cast::<u8>()
}

/// Frees memory from [`co_task_alloc_zeroed`].
pub fn co_task_free(pointer: *mut c_void) {
    // SAFETY: the pointer came from `CoTaskMemAlloc` or is null.
    unsafe { CoTaskMemFree(pointer) };
}

/// Resolves a host DLL export (used by the title's import resolution on Linux; on Windows the
/// real loader does this).
pub fn resolve(_dll: &str, _name: &str) -> Option<usize> {
    None
}
