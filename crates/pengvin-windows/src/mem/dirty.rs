//! Dirty-page tracking on Windows: pages under a watch are write-protected once clean, and the
//! vectored exception handler's `Dirty` consumer marks a page written and restores write access
//! on its first write after a reset. All three Linux watch modes (`Afforded`, `NotAfforded`,
//! `Every`) run through this one mechanism; `Every` differs only in what callers expect back.

use std::ops::Range;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, AtomicU16, AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{EXCEPTION_ACCESS_VIOLATION, STATUS_IN_PAGE_ERROR};

use super::os;
use super::table::{Access, State, Table, transact};
use super::PAGE;
use crate::fault::{self, FaultContext, FaultInfo, Order};

// Page state bits.
const WATCHED: u16 = 1 << 0;
const DIRTY: u16 = 1 << 1;
const PROTECTED: u16 = 1 << 2;
const OPEN: u16 = 1 << 3;
const RESETTING: u16 = 1 << 4;
const ORIG_RW: u16 = 1 << 5;
const ORIG_READ: u16 = 1 << 6;
const ORIG_EXEC: u16 = 1 << 7;
const REFLT: u16 = 1 << 8;
const ORIG_MASK: u16 = ORIG_RW | ORIG_READ | ORIG_EXEC;

const LEAF_BITS: usize = 18; // 1 GiB of pages per leaf
const LEAF_PAGES: usize = 1 << LEAF_BITS;
const LEAVES: usize = 1 << 17; // 128 TiB of address space

#[repr(align(64))]
struct Leaf([AtomicU16; LEAF_PAGES]);

static TOP: [AtomicPtr<Leaf>; LEAVES] = [const { AtomicPtr::new(null_mut()) }; LEAVES];

fn leaf_at(page: usize) -> Option<&'static Leaf> {
    let top = page >> LEAF_BITS;
    if top >= LEAVES {
        return None;
    }
    let leaf = TOP[top].load(Ordering::Acquire);
    // SAFETY: published leaves live for the process and hold LEAF_PAGES entries.
    (!leaf.is_null()).then(|| unsafe { &*leaf })
}

fn leaf_make(page: usize) -> Option<&'static Leaf> {
    let top = page >> LEAF_BITS;
    if top >= LEAVES {
        return None;
    }
    let existing = TOP[top].load(Ordering::Acquire);
    if !existing.is_null() {
        // SAFETY: as `leaf_at`.
        return Some(unsafe { &*existing });
    }
    let layout = std::alloc::Layout::from_size_align(LEAF_PAGES * size_of::<AtomicU16>(), 64).ok()?;
    // SAFETY: a zeroed allocation is a valid all-zero `Leaf` (atomics of zero are valid), and
    // it lives for the process.
    let raw = unsafe { std::alloc::alloc_zeroed(layout) } as *mut Leaf;
    if raw.is_null() {
        return None;
    }
    let leaf: &'static Leaf = unsafe { &*raw };
    match TOP[top].compare_exchange(null_mut(), raw, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(leaf),
        Err(_) => {
            // Someone else published a leaf; ours leaks (small, rare race).
            leaf_at(page)
        }
    }
}

fn word_of(at: usize) -> Option<&'static AtomicU16> {
    let page = at >> 12;
    let leaf = leaf_at(page)?;
    Some(&leaf.0[page & (LEAF_PAGES - 1)])
}

fn word_make(at: usize) -> Option<&'static AtomicU16> {
    let page = at >> 12;
    let leaf = leaf_make(page)?;
    Some(&leaf.0[page & (LEAF_PAGES - 1)])
}

fn orig_bits(access: Access) -> u16 {
    let mut bits = 0;
    if access.bits() & super::table::PROT_READ != 0 {
        bits |= ORIG_READ;
    }
    if access.bits() & super::table::PROT_WRITE != 0 {
        bits |= ORIG_RW;
    }
    if access.bits() & super::table::PROT_EXEC != 0 {
        bits |= ORIG_EXEC;
    }
    bits
}

fn orig_prot(state: u16) -> u32 {
    let access = match (state & ORIG_READ != 0, state & ORIG_RW != 0, state & ORIG_EXEC != 0) {
        (false, false, false) => Access::None,
        (_, false, false) => Access::Read,
        (_, true, false) => Access::ReadWrite,
        (_, false, true) => Access::ReadExecute,
        (_, true, true) => Access::ReadWriteExecute,
    };
    os::prot(access)
}

// ---- public types ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Faults {
    Afforded,
    NotAfforded,
    /// A fault on the first write to every page after each reset, our own pages too.
    Every,
}

impl Faults {
    fn afforded(self) -> bool {
        self != Faults::NotAfforded
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Kernel,
    Faults,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Asked,
    NotWatched,
    Kernel(i32),
    Router(String),
    NotAfforded { at: usize },
    Watched(Faults),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Asked => write!(f, "not a range of whole pages in one reservation"),
            Refusal::NotWatched => write!(f, "no watched reservation holds the range"),
            Refusal::Kernel(errno) => write!(
                f,
                "the kernel refused its write watch: {}",
                std::io::Error::from_raw_os_error(*errno)
            ),
            Refusal::Router(why) => write!(f, "the fault router: {why}"),
            Refusal::NotAfforded { at } => write!(f, "{at:#x} cannot be watched for writes"),
            Refusal::Watched(faults) => write!(f, "the reservation is already watched as {faults:?}"),
        }
    }
}

impl std::error::Error for Refusal {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub pages: Vec<usize>,
    pub stopped: usize,
    pub blind: usize,
    /// Ranges skipped by a drain because they changed since the CPU view was read.
    pub remapped: Vec<Range<usize>>,
}

pub fn unprotected() -> u64 {
    0
}

pub fn unprotected_why() -> Option<std::io::Error> {
    None
}

static WATCHES: AtomicU64 = AtomicU64::new(0);
static STORE_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Changes when a watch begins or a watched reservation is released, split or joined.
pub fn watches() -> u64 {
    WATCHES.load(Ordering::Acquire)
}

pub(super) fn released() {
    WATCHES.fetch_add(1, Ordering::AcqRel);
}

pub(super) fn store_generation() -> u64 {
    STORE_GENERATION.load(Ordering::Acquire)
}

pub(super) fn bump_store_generation(generation: u64) {
    STORE_GENERATION.store(generation, Ordering::Release);
}

fn install() -> Result<(), String> {
    fault::register(Order::Dirty, &[EXCEPTION_ACCESS_VIOLATION as u32, STATUS_IN_PAGE_ERROR as u32], on_dirty)
}

unsafe fn on_dirty(code: u32, info: &FaultInfo, _ctx: &mut FaultContext) -> bool {
    if code != EXCEPTION_ACCESS_VIOLATION as u32 && code != STATUS_IN_PAGE_ERROR as u32 {
        return false;
    }
    if !info.write || info.address == 0 {
        return false;
    }
    let page = info.address & !(PAGE - 1);
    let Some(word) = word_of(page) else { return false };
    let mut state = word.load(Ordering::Acquire);
    if state & WATCHED == 0 {
        return false;
    }
    let during_reset = state & RESETTING != 0;
    if during_reset {
        let mut spins = 0u32;
        loop {
            state = word.load(Ordering::Acquire);
            if state & RESETTING == 0 || spins > 100_000 {
                break;
            }
            std::hint::spin_loop();
            spins += 1;
        }
    }
    if state & WATCHED == 0 {
        return false;
    }
    // Give write access back and remember the page was written.
    let prot = orig_prot(state);
    let _ = os::protect_piece(page, PAGE, prot);
    // A concurrent reset may hold the word; retry.
    loop {
        let current = word.load(Ordering::Acquire);
        let mut wanted = (current | DIRTY) & !PROTECTED;
        if during_reset {
            wanted |= REFLT;
        }
        match word.compare_exchange_weak(current, wanted, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(_) => std::hint::spin_loop(),
        }
    }
    true
}

fn arm_page(page: usize, access: Access) {
    let Some(word) = word_make(page) else { return };
    let orig = orig_bits(access);
    let mut state = word.load(Ordering::Acquire);
    loop {
        let next = (state & !(ORIG_MASK | PROTECTED)) | orig | WATCHED | DIRTY;
        match word.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(current) => state = current,
        }
    }
}

/// Pages just mapped with `access` inside a watched reservation: written until the next reset.
pub(super) fn committed(at: usize, end: usize, _watch: Faults, access: Access) -> Vec<Range<usize>> {
    if access == Access::None {
        for page in (at..end).step_by(PAGE) {
            if let Some(word) = word_of(page) {
                word.store(0, Ordering::Release);
            }
        }
        return Vec::new();
    }
    for page in (at..end).step_by(PAGE) {
        arm_page(page, access);
    }
    Vec::new()
}

/// The protection of watched pages changed: remember their new access and re-arm clean pages.
pub(super) fn reprotected(at: usize, end: usize, access: Access) {
    let orig = orig_bits(access);
    for page in (at..end).step_by(PAGE) {
        let Some(word) = word_of(page) else { continue };
        let mut state = word.load(Ordering::Acquire);
        loop {
            if state & WATCHED == 0 {
                break;
            }
            let clean = state & DIRTY == 0 && state & OPEN == 0 && access.bits() & super::table::PROT_WRITE != 0;
            let mut next = (state & !(ORIG_MASK | PROTECTED | REFLT)) | orig;
            if clean {
                next |= PROTECTED;
            }
            match word.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if clean {
                        let _ = os::protect_piece(page, PAGE, os::prot(Access::Read));
                    }
                    break;
                }
                Err(current) => state = current,
            }
        }
    }
}

pub fn watch(base: usize, faults: Faults) -> Result<(), Refusal> {
    install().map_err(Refusal::Router)?;
    transact(|table| {
        let held = table.reservation(base).filter(|held| held.range.start == base);
        let range = held.ok_or(Refusal::NotWatched)?.range;
        if let Some((_, watching)) = table.watched(base)
            && (watching == Faults::Every) != (faults == Faults::Every)
        {
            return Err(Refusal::Watched(watching));
        }
        let rows = table.over(range.clone());
        for row in rows.iter().filter(|row| row.state == State::Committed) {
            committed(row.range.start, row.range.end, faults, row.access);
        }
        table.set_watch(base, faults).ok().ok_or(Refusal::NotWatched)?;
        released();
        for row in rows.iter().filter(|row| row.state == State::Committed) {
            table.watched_by(row.range.clone(), Method::Faults, &range);
        }
        Ok(())
    })
}

pub fn method(at: usize) -> Option<Method> {
    let info = super::table::query(at)?;
    (info.state == State::Committed).then_some(info.method)
}

fn pages(at: usize, len: usize) -> Result<Range<usize>, Refusal> {
    let end = at
        .checked_add(len)
        .and_then(|end| end.checked_next_multiple_of(PAGE))
        .filter(|_| len > 0)
        .ok_or(Refusal::Asked)?;
    Ok(at - at % PAGE..end)
}

#[derive(Debug)]
pub enum DrainItem {
    Ok(Written),
    Fallback,
}

/// Drains `(at, end, store_generation)` requests in one table transaction.
pub fn drain_many(requests: &[(usize, usize, u64)], accept: impl Fn(usize, u64) -> bool) -> Vec<DrainItem> {
    if requests.is_empty() {
        return Vec::new();
    }
    transact(|table| {
        let mut out = Vec::with_capacity(requests.len());
        for &(at, end, _stores) in requests {
            if end <= at || !at.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) {
                out.push(DrainItem::Fallback);
                continue;
            }
            let mut valid = true;
            let mut cur = at;
            while cur < end {
                let Some((held, faults, shell)) = table.watched_with_shell(cur) else {
                    valid = false;
                    break;
                };
                if faults != Faults::Every || !accept(held.start, shell) {
                    valid = false;
                    break;
                }
                cur = held.end.min(end);
            }
            if !valid {
                out.push(DrainItem::Fallback);
                continue;
            }
            let mut found = Written::default();
            collect_pages(at, end, true, usize::MAX, &mut found);
            out.push(DrainItem::Ok(found));
        }
        out
    })
}

pub fn written(at: usize, len: usize, reset: bool, max: usize) -> Result<Written, Refusal> {
    collect(at, len, reset, max, None, false).map(|(found, _)| found)
}

/// Drain written pages and report whether the watch is an `Every` watch.
pub fn drain(at: usize, len: usize, stores: u64) -> Result<(Written, bool), Refusal> {
    collect(at, len, true, usize::MAX, Some(stores), true)
}

fn collect_pages(at: usize, end: usize, reset: bool, max: usize, found: &mut Written) {
    let mut page = at;
    while page < end && found.pages.len() < max {
        let Some(word) = word_of(page) else {
            page += PAGE;
            continue;
        };
        let state = word.load(Ordering::Acquire);
        if state & WATCHED != 0 && state & DIRTY != 0 {
            found.pages.push(page);
            if reset {
                reset_page(page, word, state);
            }
        }
        page += PAGE;
    }
    found.stopped = if found.pages.len() >= max {
        found.pages.last().map_or(at, |&last| last + PAGE)
    } else {
        end
    };
}

fn reset_page(page: usize, word: &AtomicU16, state: u16) {
    // Mark the page as being reset so a concurrent fault waits and reports itself again.
    let mut current = state;
    loop {
        match word.compare_exchange_weak(current, current | RESETTING, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(seen) => {
                current = seen;
                if current & WATCHED == 0 || current & DIRTY == 0 {
                    return;
                }
            }
        }
    }
    let write = current & ORIG_RW != 0;
    let opened = current & OPEN != 0;
    if write && !opened {
        let _ = os::protect_piece(page, PAGE, os::prot(Access::Read));
    }
    loop {
        let seen = word.load(Ordering::Acquire);
        let mut next = (seen & !(DIRTY | RESETTING | REFLT | PROTECTED)) | (seen & REFLT);
        if seen & REFLT != 0 {
            next |= DIRTY;
        }
        if write && !opened && seen & REFLT == 0 {
            next |= PROTECTED;
        }
        match word.compare_exchange_weak(seen, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(_) => std::hint::spin_loop(),
        }
    }
}

fn collect(
    at: usize,
    len: usize,
    reset: bool,
    max: usize,
    drain: Option<u64>,
    _fast_drain: bool,
) -> Result<(Written, bool), Refusal> {
    let range = pages(at, len)?;
    let mut found = Written {
        stopped: range.start,
        ..Written::default()
    };
    let faults = transact(|table| {
        let (held, faults) = table.watched(range.start).ok_or(Refusal::NotWatched)?;
        if range.end > held.end {
            return Err(Refusal::NotWatched);
        }
        Ok(faults)
    })?;
    let _ = drain;
    collect_pages(range.start, range.end, reset, max, &mut found);
    Ok((found, faults == Faults::Every))
}

/// Whether a listing of `[at, at + len)` could list a page: false only where none was written
/// since its reset. No lock and no system call.
pub fn maybe_written(at: usize, len: usize) -> bool {
    let Ok(range) = pages(at, len) else { return false };
    let mut page = range.start;
    while page < range.end {
        if let Some(word) = word_of(page) {
            let state = word.load(Ordering::Acquire);
            if state & WATCHED != 0 && state & DIRTY != 0 {
                return true;
            }
        }
        page += PAGE;
    }
    false
}

pub fn reset(at: usize, len: usize) -> Result<(), Refusal> {
    written(at, len, true, usize::MAX).map(|_| ())
}

#[must_use = "the pages are open only while this lives: hold it across the system call"]
#[derive(Debug, Default)]
pub struct Opened {
    held: Vec<usize>,
    given: usize,
    refused: bool,
}

impl Opened {
    pub fn given(&self) -> usize {
        self.given
    }

    pub fn refused(&self) -> bool {
        self.refused
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        close(&self.held);
    }
}

/// Whether [`open`] still holds any of `[at, end)`.
pub(super) fn is_open(at: usize, end: usize) -> bool {
    let mut page = at;
    while page < end {
        if let Some(word) = word_of(page) {
            let state = word.load(Ordering::Acquire);
            if state & WATCHED != 0 && state & OPEN != 0 {
                return true;
            }
        }
        page += PAGE;
    }
    false
}

/// Gives `[at, at + len)` write access until the value drops, for a system call about to write
/// them, without marking the pages written.
pub fn open(at: usize, len: usize) -> Opened {
    let Ok(range) = pages(at, len) else {
        return Opened::default();
    };
    let mut held = Vec::new();
    let mut given = 0usize;
    let mut refused = false;
    for page in (range.start..range.end).step_by(PAGE) {
        let Some(word) = word_of(page) else { continue };
        loop {
            let state = word.load(Ordering::Acquire);
            if state & WATCHED == 0 {
                break;
            }
            if state & RESETTING != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut next = state | OPEN;
            let unprotect = state & PROTECTED != 0;
            if unprotect {
                next &= !PROTECTED;
            }
            match word.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if unprotect {
                        if os::protect_piece(page, PAGE, orig_prot(state)).is_err() {
                            refused = true;
                        } else {
                            given += 1;
                        }
                    }
                    held.push(page);
                    break;
                }
                Err(_) => std::hint::spin_loop(),
            }
        }
    }
    Opened { held, given, refused }
}

fn close(held: &[usize]) {
    for &page in held {
        let Some(word) = word_of(page) else { continue };
        loop {
            let state = word.load(Ordering::Acquire);
            let mut next = state & !OPEN;
            let clean = state & WATCHED != 0 && state & DIRTY == 0 && state & ORIG_RW != 0;
            if clean {
                next |= PROTECTED;
            }
            match word.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if clean {
                        let _ = os::protect_piece(page, PAGE, os::prot(Access::Read));
                    }
                    break;
                }
                Err(_) => std::hint::spin_loop(),
            }
        }
    }
}

/// The driver mapped over `[at, at + len)` inside watched reservations: those pages read as
/// written until the next reset.
pub fn remapped(at: usize, len: usize) {
    let Ok(range) = pages(at, len) else { return };
    transact(|table| {
        for row in table.over(range.clone()) {
            if row.state != State::Committed {
                continue;
            }
            let Some((_, watch)) = table.watched(row.range.start) else { continue };
            for page in (row.range.start..row.range.end).step_by(PAGE) {
                let Some(word) = word_make(page) else { continue };
                let orig = orig_bits(row.access);
                let mut state = word.load(Ordering::Acquire);
                loop {
                    let next = (state & !(ORIG_MASK | PROTECTED)) | orig | WATCHED | DIRTY;
                    match word.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
                        Ok(_) => break,
                        Err(seen) => state = seen,
                    }
                }
                let _ = os::protect_piece(page, PAGE, os::prot(row.access));
            }
            let _ = watch;
        }
    });
}

pub(super) fn gone(at: usize, end: usize) {
    for page in (at..end).step_by(PAGE) {
        if let Some(word) = word_of(page) {
            word.store(0, Ordering::Release);
        }
    }
}

pub(super) fn replace<E>(
    at: usize,
    end: usize,
    _method: Method,
    replace: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    gone(at, end);
    replace()
}

pub(super) fn replace_prefix(at: usize, _end: usize, _method: Method, replace: impl FnOnce() -> usize) -> usize {
    let done = replace();
    gone(at, at + done);
    done
}

pub(super) fn protect(at: usize, end: usize, _method: Method, _watch: Option<Faults>, access: Access) -> bool {
    os::protect_range(at, end, os::prot(access)).is_ok()
}

/// Our own pages watched for writes (no reservation needed).
#[derive(Debug)]
pub struct Own(Range<usize>);

impl Own {
    pub fn new(at: usize, len: usize) -> Option<Self> {
        install().ok()?;
        let range = pages(at, len).ok()?;
        for page in (range.start..range.end).step_by(PAGE) {
            let word = word_make(page)?;
            let mut state = word.load(Ordering::Acquire);
            loop {
                // Pages are already written until the first drain, then tracked by faults.
                let next = state | WATCHED | DIRTY | ORIG_RW | ORIG_READ;
                match word.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(seen) => state = seen,
                }
            }
        }
        Some(Self(range))
    }

    /// Lists pages written since the last drain (and resets them), if none is reserved by the table.
    pub fn drain(&self, pages: &mut Vec<usize>) -> bool {
        let free = transact(|table: &mut Table| {
            table.reservation(self.0.start).is_none() && table.reservation(self.0.end - 1).is_none()
        });
        if !free {
            return false;
        }
        let mut page = self.0.start;
        while page < self.0.end {
            let Some(word) = word_of(page) else { break };
            let state = word.load(Ordering::Acquire);
            if state & WATCHED != 0 && state & DIRTY != 0 {
                pages.push(page);
                reset_page(page, word, state);
            }
            page += PAGE;
        }
        true
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        for page in (self.0.start..self.0.end).step_by(PAGE) {
            if let Some(word) = word_of(page) {
                let state = word.swap(0, Ordering::AcqRel);
                if state & PROTECTED != 0 && state & ORIG_RW != 0 {
                    let _ = os::protect_piece(page, PAGE, orig_prot(state));
                }
            }
        }
    }
}

