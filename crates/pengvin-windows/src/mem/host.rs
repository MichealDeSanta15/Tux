//! The host's own memory: this executable, its DLLs and what the host or a mod mapped itself.

use std::ops::Range;

use super::os::{self, Kind as PieceKind};
use super::{Access, Refused, PAGE, PROT_EXEC, PROT_READ, PROT_WRITE};

/// Pages of one image with one access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRun {
    pub image: Range<usize>,
    /// From the page asked about to the end of the run.
    pub run: Range<usize>,
    pub access: Access,
}

pub(super) fn access_of(prot: i32) -> Access {
    let has = |bit| prot & bit != 0;
    match (has(PROT_READ), has(PROT_WRITE), has(PROT_EXEC)) {
        (false, false, false) => Access::None,
        (_, false, false) => Access::Read,
        (_, true, false) => Access::ReadWrite,
        (_, false, true) => Access::ReadExecute,
        (_, true, true) => Access::ReadWriteExecute,
    }
}

fn bits_of_protect(protect: u32) -> i32 {
    match os::access_of(protect) {
        Access::None => 0,
        Access::Read => PROT_READ,
        Access::ReadWrite => PROT_READ | PROT_WRITE,
        Access::ReadExecute => PROT_READ | PROT_EXEC,
        Access::ReadWriteExecute => PROT_READ | PROT_WRITE | PROT_EXEC,
    }
}

/// The private committed memory (image or anonymous) holding `at`: its allocation range and piece.
fn private_at(at: usize) -> Option<(Range<usize>, os::Piece)> {
    let piece = os::query(at)?;
    if piece.kind != PieceKind::Other || piece.allocation == 0 {
        return None;
    }
    let base = piece.allocation;
    let mut end = base;
    let mut cur = base;
    let mut guard = 0;
    loop {
        let Some(p) = os::query(cur) else { break };
        if p.allocation != base || p.end() <= cur {
            break;
        }
        end = p.end();
        cur = end;
        guard += 1;
        if guard > 4096 {
            break;
        }
    }
    Some((base..end, piece))
}

/// The page-aligned segment of the host image that holds `at`.
pub fn host_segment(at: usize) -> Option<Range<usize>> {
    private_at(at).map(|(image, _)| image)
}

/// The run of host pages that `at` is in.
pub fn host_run(at: usize) -> Option<HostRun> {
    let (image, piece) = private_at(at)?;
    let page = at - at % PAGE;
    let run_end = piece.end().min(image.end);
    Some(HostRun {
        image,
        run: page..run_end,
        access: access_of(bits_of_protect(piece.prot)),
    })
}

/// The access Windows gives the page at `at`, for memory the table does not hold. `None` where
/// nothing is mapped.
pub fn kernel_access(at: usize) -> Option<Access> {
    super::mapping_at(at - at % PAGE).map(|mapping| mapping.access())
}

/// The start of the first host segment after `at`.
pub fn next_host_segment(at: usize) -> Option<usize> {
    let mut cur = at.checked_add(PAGE)? & !(PAGE - 1);
    for _ in 0..1_000_000 {
        let piece = os::query(cur)?;
        if piece.end() <= cur {
            return None;
        }
        if piece.kind == PieceKind::Other && piece.base > at {
            return Some(piece.base);
        }
        if piece.kind == PieceKind::Other && piece.base <= at && piece.end() > at {
            // Inside a host segment: the next one starts after this allocation.
            let (_, alloc) = private_at(cur)?;
            cur = alloc.end();
            continue;
        }
        cur = piece.end();
    }
    None
}

/// From the end of the last host segment at or before `at` to the start of the first one after
/// it: the span around `at` no host segment is in, when none holds `at`.
pub fn host_gap(at: usize) -> Range<usize> {
    let mut start = 0usize;
    let mut end = usize::MAX;
    let mut cur = 0x1_0000usize;
    for _ in 0..2_000_000 {
        let Some(piece) = os::query(cur) else { break };
        if piece.end() <= cur {
            break;
        }
        if piece.kind == PieceKind::Other {
            if piece.end() <= at {
                start = start.max(piece.end());
            } else if piece.base > at {
                end = end.min(piece.base);
            }
        }
        if cur > at && piece.kind == PieceKind::Other && piece.base > at {
            break;
        }
        cur = piece.end();
    }
    start..end
}

/// Changes the access of pages of one host segment, and answers the first page's before.
pub fn protect_host(at: usize, len: usize, access: Access) -> Result<Access, Refused> {
    let end = at
        .checked_add(len)
        .and_then(|end| end.checked_next_multiple_of(PAGE))
        .filter(|_| len > 0)
        .ok_or(Refused::Asked)?;
    let range = at - at % PAGE..end;
    let (image, _) = private_at(at).ok_or(Refused::NotReserved)?;
    if range.end > image.end {
        return Err(Refused::NotReserved);
    }
    let before = kernel_access(range.start).ok_or(Refused::NotCommitted)?;
    os::protect_range(range.start, range.end, os::prot(access)).map_err(|(error, _)| error)?;
    Ok(before)
}

/// Keeps our own code resident; Windows has no `MADV_POPULATE_READ`, and code pages are already
/// resident while executed.
pub fn touch_own_code() -> std::io::Result<()> {
    Ok(())
}
