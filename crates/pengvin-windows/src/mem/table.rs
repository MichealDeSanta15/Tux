//! The title's address space: reservations, commits, protections and store mappings, over
//! Win32 placeholders and section views. The table's model is the same as the Linux one.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ops::Range;

use pengvin_probe::{Condvar, Mutex, MutexGuard};
use windows_sys::Win32::Foundation::HANDLE;

use super::dirty::{self, Faults, Method};
use super::os::{self, Kind as PieceKind};
use super::bits;

pub const PAGE: usize = 4096;
pub const SPACE: Range<usize> = (4 << 20)..(1 << 37);

pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    None,
    Read,
    ReadWrite,
    ReadExecute,
    ReadWriteExecute,
}

impl Access {
    pub fn bits(self) -> i32 {
        match self {
            Access::None => 0,
            Access::Read => PROT_READ,
            Access::ReadWrite => PROT_READ | PROT_WRITE,
            Access::ReadExecute => PROT_READ | PROT_EXEC,
            Access::ReadWriteExecute => PROT_READ | PROT_WRITE | PROT_EXEC,
        }
    }

    fn prot(self) -> u32 {
        os::prot(self)
    }

    fn writable(self) -> bool {
        self.bits() & PROT_WRITE != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Reserved,
    Committed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Nothing,
    Anonymous,
    Store { store: Store, offset: u64 },
}

impl Source {
    pub fn shown(self) -> bool {
        matches!(self, Source::Store { .. })
    }

    fn skip(self, by: usize) -> Source {
        match self {
            Source::Store { store, offset } => Source::Store {
                store,
                offset: offset + by as u64,
            },
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Title,
    Image,
    Ours,
}

#[derive(Clone, Copy, Debug)]
pub enum Place {
    Anywhere,
    At(usize),
    Within { lowest: usize, highest: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Asked,
    Taken,
    NoRoom,
    NotReserved,
    NotCommitted,
    Stores,
    Gone,
    Shape,
    Pinned,
    Kernel(i32),
}

impl Refused {
    pub fn errno(self) -> i32 {
        match self {
            Refused::Taken => 183,
            Refused::NoRoom => 8,
            Refused::Pinned => 170,
            Refused::Kernel(errno) => errno,
            _ => 87,
        }
    }

    pub(crate) fn kernel() -> Refused {
        Refused::Kernel(std::io::Error::last_os_error().raw_os_error().unwrap_or(31))
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Asked => write!(f, "not a range of whole pages, or not aligned as asked"),
            Refused::Taken => write!(f, "something is mapped there"),
            Refused::NoRoom => write!(f, "no room of that size and alignment"),
            Refused::NotReserved => write!(f, "not inside one reservation of the table"),
            Refused::NotCommitted => write!(f, "a page there is not committed"),
            Refused::Stores => write!(f, "pages of a store are shown there"),
            Refused::Gone => write!(f, "a page of the store was given back"),
            Refused::Shape => write!(f, "the reservations there do not have the shape the call needs"),
            Refused::Pinned => write!(f, "a pin holds the pages there"),
            Refused::Kernel(errno) => write!(f, "{}", std::io::Error::from_raw_os_error(*errno)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    Now,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub range: Range<usize>,
    pub owner: Owner,
    pub shell: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub reservation: Reservation,
    pub run: Range<usize>,
    pub state: State,
    pub access: Access,
    pub source: Source,
    pub method: Method,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Around {
    pub held: Option<Range<usize>>,
    pub before: usize,
    pub after: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Anonymous {
    pub title: usize,
    pub image: usize,
    pub ours: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub range: Range<usize>,
    pub state: State,
    pub access: Access,
    pub source: Source,
    pub method: Method,
    pub owner: Owner,
    pub shell: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    end: usize,
    state: State,
    access: Access,
    source: Source,
    method: Method,
    published: bool,
}

const RESERVED: Run = Run {
    end: 0,
    state: State::Reserved,
    access: Access::None,
    source: Source::Nothing,
    method: Method::Kernel,
    published: true,
};

impl Run {
    fn joins(&self, start: usize, next: &Run) -> bool {
        (self.state, self.access, self.method, self.published)
            == (next.state, next.access, next.method, next.published)
            && self.source.skip(self.end - start) == next.source
    }

    fn shows(&self) -> bool {
        self.source.shown()
    }

    fn shown(&self) -> bool {
        self.source.shown() && self.published
    }

    fn readable(&self) -> bool {
        self.state == State::Committed && self.access != Access::None && self.mapped()
    }

    fn mapped(&self) -> bool {
        match self.source {
            Source::Nothing => false,
            Source::Store { .. } => self.access != Access::None,
            Source::Anonymous => true,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Held {
    end: usize,
    owner: Owner,
    shell: u64,
    watch: Option<Faults>,
}

#[derive(Clone, Copy, Debug)]
struct View {
    end: usize,
    section: usize,
    offset: u64,
}

struct Section {
    handle: usize,
    refs: usize,
}

// ---- stores ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Store(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ram,
    Card,
}

#[derive(Clone, Debug)]
pub struct Pages {
    pub kind: Kind,
    pub fd: i32,
    pub ours: bool,
    pub bytes: usize,
    pub grain: usize,
    pub offsets: Vec<Option<u64>>,
    pub whole: bool,
    pub window: bool,
    /// Pages of another memory are moved over this file's at title addresses.
    pub homed: bool,
}

pub(super) struct Stored {
    pages: Pages,
    section: usize,
    window: usize,
    shown: Vec<usize>,
    views: Views,
}

const SHORT: usize = 2 << 20;

#[derive(Default)]
struct Views {
    short: BTreeMap<(u64, usize), usize>,
    long: Vec<(u64, usize, usize)>,
}

impl Views {
    fn show(&mut self, offset: u64, at: usize, len: usize) {
        if len <= SHORT {
            self.short.insert((offset, at), len);
        } else {
            self.long.push((offset, at, len));
        }
    }

    fn over(&self, from: u64, to: u64) -> impl Iterator<Item = (u64, usize, usize)> + '_ {
        let short = self
            .short
            .range((from.saturating_sub(SHORT as u64), 0)..(to, 0))
            .map(|(&(offset, at), &len)| (offset, at, len));
        short
            .chain(self.long.iter().copied())
            .filter(move |&(offset, _, len)| offset < to && offset + len as u64 > from)
    }

    fn hide(&mut self, offset: u64, at: usize, len: usize) {
        let to = offset + len as u64;
        let delta = at.wrapping_sub(offset as usize);
        let hit: Vec<(u64, usize, usize)> = self
            .over(offset, to)
            .filter(|&(o, a, _)| a.wrapping_sub(o as usize) == delta)
            .collect();
        for (o, a, l) in hit {
            if l <= SHORT {
                self.short.remove(&(o, a));
            } else {
                self.long.retain(|&(lo, la, _)| (lo, la) != (o, a));
            }
            if o < offset {
                self.show(o, a, (offset - o) as usize);
            }
            let end = o + l as u64;
            if end > to {
                self.show(to, a + (to - o) as usize, (end - to) as usize);
            }
        }
    }
}

struct Piece {
    at: usize,
    len: usize,
    page: u64,
    within: usize,
}

impl Stored {
    fn page_len(&self, page: usize) -> usize {
        self.pages
            .grain
            .min(self.pages.bytes - page * self.pages.grain)
    }

    fn pieces(&self, at: usize, len: usize, offset: u64) -> Result<Vec<Piece>, Refused> {
        let mut pieces = Vec::new();
        let mut done = 0;
        while done < len {
            let from = offset as usize + done;
            let (page, within) = (from / self.pages.grain, from % self.pages.grain);
            let n = (self.pages.grain - within).min(len - done);
            let first = self.pages.offsets[page].ok_or(Refused::Gone)?;
            pieces.push(Piece {
                at: at + done,
                len: n,
                page: first,
                within,
            });
            done += n;
        }
        Ok(pieces)
    }

    fn count(&mut self, offset: u64, at: usize, len: usize, shown: bool) {
        if shown {
            self.views.show(offset, at, len);
        } else {
            self.views.hide(offset, at, len);
        }
        let mut done = 0;
        while done < len {
            let from = offset as usize + done;
            let (page, within) = (from / self.pages.grain, from % self.pages.grain);
            let n = (self.pages.grain - within).min(len - done);
            if shown {
                self.shown[page] += n;
            } else {
                self.shown[page] -= n;
            }
            done += n;
        }
    }
}

// ---- pins ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinKind {
    Pin(Access),
    Claim,
}

#[derive(Clone, Debug)]
struct PinHold {
    id: u64,
    range: Range<usize>,
    kind: PinKind,
    thread: std::thread::ThreadId,
}

static LET_GO: Condvar = Condvar::new();

#[must_use]
#[derive(Debug)]
pub struct Pin {
    id: u64,
    range: Range<usize>,
}

#[must_use]
#[derive(Debug)]
pub struct Claim {
    id: u64,
}

fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

fn gives(keeps: Access, needs: Access) -> bool {
    keeps.bits() & needs.bits() == needs.bits()
}

// ---- the table ----

pub struct Table {
    holds: Vec<Range<usize>>,
    reservations: BTreeMap<usize, Held>,
    runs: BTreeMap<usize, Run>,
    store_changes: BTreeMap<usize, u64>,
    stores: Vec<Option<Stored>>,
    pins: Vec<PinHold>,
    next_hold: u64,
    waiting: Option<Range<usize>>,
    views: BTreeMap<usize, View>,
    sections: Vec<Option<Section>>,
}

fn pages(at: usize, len: usize) -> Result<Range<usize>, Refused> {
    let end = at
        .checked_add(len)
        .and_then(|end| end.checked_next_multiple_of(PAGE))
        .filter(|_| len > 0)
        .ok_or(Refused::Asked)?;
    Ok(at - at % PAGE..end)
}

fn first_gap(taken: &[(usize, usize)], lowest: usize, highest: usize, align: usize, len: usize) -> Option<usize> {
    let mut at = lowest.checked_next_multiple_of(align)?;
    for &(start, end) in taken {
        if end <= at {
            continue;
        }
        if start >= at.checked_add(len)? {
            break;
        }
        at = end.checked_next_multiple_of(align)?;
    }
    (at.checked_add(len)? <= highest).then_some(at)
}

impl Table {
    const fn new() -> Table {
        Table {
            holds: Vec::new(),
            reservations: BTreeMap::new(),
            runs: BTreeMap::new(),
            store_changes: BTreeMap::new(),
            stores: Vec::new(),
            pins: Vec::new(),
            next_hold: 0,
            waiting: None,
            views: BTreeMap::new(),
            sections: Vec::new(),
        }
    }

    // ---- views and sections ----

    fn add_section(&mut self, handle: HANDLE, refs: usize) -> usize {
        let handle = handle as usize;
        if let Some(at) = self.sections.iter().position(Option::is_none) {
            self.sections[at] = Some(Section { handle, refs });
            at
        } else {
            self.sections.push(Some(Section { handle, refs }));
            self.sections.len() - 1
        }
    }

    fn drop_section_ref(&mut self, id: usize) {
        let close = if let Some(section) = self.sections.get_mut(id).and_then(Option::as_mut) {
            section.refs = section.refs.saturating_sub(1);
            if section.refs == 0 {
                let handle = section.handle;
                self.sections[id] = None;
                Some(handle)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(handle) = close {
            os::close_handle(handle as HANDLE);
        }
    }

    fn section_handle(&self, id: usize) -> Result<HANDLE, Refused> {
        self.sections
            .get(id)
            .and_then(Option::as_ref)
            .map(|section| section.handle as HANDLE)
            .ok_or(Refused::Asked)
    }

    /// Splits the view holding `at` (when `at` is strictly inside it) into views ending and
    /// starting at `at`, preserving per-page protection and backing.
    fn view_split(&mut self, at: usize) -> Result<(), Refused> {
        let Some((&start, view)) = self.views.range(..=at).next_back() else {
            return Ok(());
        };
        let (end, section, offset) = (view.end, view.section, view.offset);
        if at <= start || at >= end {
            return Ok(());
        }
        let regions = os::pieces(start, end);
        os::unmap_preserve(start)?;
        self.views.remove(&start);
        os::split_placeholder(at)?;
        // `map_regions` looks the section up for each half, so the old view's reference is only
        // given back once both halves are mapped: with this view the last one, dropping it first
        // would close the handle out from under the remap.
        self.map_regions(section, start, at, offset, &regions)?;
        self.map_regions(section, at, end, offset + (at - start) as u64, &regions)?;
        self.drop_section_ref(section);
        Ok(())
    }

    fn map_regions(
        &mut self,
        section: usize,
        from: usize,
        to: usize,
        base_offset: u64,
        regions: &[os::Piece],
    ) -> Result<(), Refused> {
        if from >= to {
            return Ok(());
        }
        let handle = self.section_handle(section)?;
        let mut bounds: Vec<(usize, usize, u32)> = Vec::new();
        for region in regions {
            let s = region.base.max(from);
            let e = region.end().min(to);
            if s < e {
                bounds.push((s, e, region.prot));
            }
        }
        // `bounds` covers [from, to) in order; split the placeholder at each boundary.
        for &(s, _, _) in &bounds {
            if s > from {
                os::split_placeholder(s)?;
            }
        }
        for &(s, e, prot) in &bounds {
            let offset = base_offset + (s - from) as u64;
            os::map_view(handle, s, offset, e - s, prot)?;
            self.views.insert(s, View { end: e, section, offset });
            if let Some(section) = self.sections[section].as_mut() {
                section.refs += 1;
            }
        }
        Ok(())
    }

    /// Unmaps every view in `[at, end)` to placeholders, aligning placeholder boundaries at
    /// `at` and `end`. When `merge`, adjacent placeholders are coalesced.
    fn views_unmap(&mut self, at: usize, end: usize, merge: bool) -> Result<(), Refused> {
        self.view_split(at)?;
        self.view_split(end)?;
        os::split_placeholder(at)?;
        os::split_placeholder(end)?;
        let starts: Vec<(usize, View)> = self
            .views
            .range(at..end)
            .map(|(&start, &view)| (start, view))
            .collect();
        for (start, view) in starts {
            os::unmap_preserve(start)?;
            self.views.remove(&start);
            self.drop_section_ref(view.section);
        }
        if merge {
            os::coalesce(at, end);
        }
        Ok(())
    }

    /// Maps views of `section` at `[at, at + len)` with `prot`, replacing whatever was there.
    fn map_section_views(
        &mut self,
        at: usize,
        len: usize,
        section: usize,
        offset: u64,
        prot: u32,
    ) -> Result<(), Refused> {
        let end = at + len;
        self.views_unmap(at, end, true)?;
        // Exact placeholder boundaries at the range edges.
        os::split_placeholder(at)?;
        os::split_placeholder(end)?;
        let handle = self.section_handle(section)?;
        let mut cur = at;
        while cur < end {
            let Some(piece) = os::query(cur) else { return Err(Refused::kernel()) };
            if piece.kind != PieceKind::Placeholder || piece.base != cur || piece.end() > end {
                return Err(Refused::kernel());
            }
            let view_offset = offset + (cur - at) as u64;
            os::map_view(handle, cur, view_offset, piece.size, prot)?;
            self.views.insert(cur, View { end: piece.end(), section, offset: view_offset });
            if let Some(section) = self.sections[section].as_mut() {
                section.refs += 1;
            }
            cur = piece.end();
        }
        Ok(())
    }

    fn commit_anonymous(&mut self, at: usize, len: usize, access: Access) -> Result<(), Refused> {
        let handle = os::anonymous_section(len)?;
        let id = self.add_section(handle, 1);
        let mapped = self.map_section_views(at, len, id, 0, access.prot());
        self.drop_section_ref(id);
        mapped
    }

    fn placeholder_anywhere(len: usize, align: usize) -> Result<usize, Refused> {
        let align = align.max(os::GRAN).next_power_of_two();
        let wide = len.checked_add(align).ok_or(Refused::Asked)?.next_multiple_of(os::GRAN);
        let got = os::placeholder(0, wide)?;
        let base = got.next_multiple_of(align);
        let tail_start = base + len;
        let tail_end = got + wide;
        if base > got {
            if let Err(error) = os::split_placeholder(base) {
                let _ = os::free_piece(got);
                return Err(error);
            }
            if !os::free_piece(got) {
                return Err(Refused::kernel());
            }
        }
        if tail_start < tail_end {
            if let Err(error) = os::split_placeholder(tail_start) {
                return Err(error);
            }
            if !os::free_piece(tail_start) {
                return Err(Refused::kernel());
            }
        }
        Ok(base)
    }

    // ---- holds and reservations ----

    fn held_in(&self, range: &Range<usize>) -> bool {
        self.holds.iter().any(|hold| hold.start <= range.start && range.end <= hold.end)
    }

    fn holding(&self, range: &Range<usize>) -> Result<(usize, Held), Refused> {
        self.reservations
            .range(..=range.start)
            .next_back()
            .filter(|(_, held)| range.end <= held.end)
            .map(|(&base, &held)| (base, held))
            .ok_or(Refused::NotReserved)
    }

    fn taken_in(&self, lowest: usize, highest: usize) -> Vec<(usize, usize)> {
        let first = self.reservations.range(..=lowest).next_back();
        first
            .into_iter()
            .chain(self.reservations.range(lowest.saturating_add(1)..highest))
            .map(|(&start, held)| (start, held.end))
            .collect()
    }

    pub fn hold(&mut self, space: Range<usize>) -> Result<(), String> {
        let (lo, hi) = (space.start, space.end);
        if lo >= hi || !lo.is_multiple_of(PAGE) || !hi.is_multiple_of(PAGE) {
            return Err(format!("[{lo:#x}, {hi:#x}) is not a range of whole pages"));
        }
        if self.holds.iter().any(|hold| hold.start <= lo && hi <= hold.end) {
            return Ok(());
        }
        if let Some(other) = self.holds.iter().find(|h| h.start < hi && lo < h.end) {
            return Err(format!(
                "[{lo:#x}, {hi:#x}) overlaps [{:#x}, {:#x}), held before",
                other.start, other.end
            ));
        }
        let ours: Vec<(usize, usize)> = self
            .reservations
            .range(..hi)
            .map(|(&start, held)| (start, held.end))
            .filter(|&(_, end)| end > lo)
            .collect();
        if let Some((start, end)) = ours.iter().find(|&&(s, e)| s < lo || e > hi) {
            return Err(format!(
                "our reservation [{start:#x}, {end:#x}) runs over the edge of [{lo:#x}, {hi:#x})"
            ));
        }
        if lo % os::GRAN != 0 || hi % os::GRAN != 0 {
            return Err(format!(
                "[{lo:#x}, {hi:#x}) is not aligned to the system allocation granularity"
            ));
        }
        // Unlike Linux, a Windows process already has its modules, heaps and stacks spread across
        // this range, so there is no single free placeholder of this size to take. Every mapping
        // this table makes is placed and checked explicitly by `reserve`/`commit` instead, so the
        // range is accepted without being recorded as a hold.
        let _ = (lo, hi);
        Ok(())
    }

    pub fn reserve(
        &mut self,
        place: Place,
        len: usize,
        align: usize,
        owner: Owner,
        shell: u64,
    ) -> Result<usize, Refused> {
        if len == 0 || !len.is_multiple_of(PAGE) || !align.is_power_of_two() || align < PAGE {
            return Err(Refused::Asked);
        }
        let base = match place {
            Place::Anywhere => Self::placeholder_anywhere(len, align)?,
            Place::At(at) => {
                let range = at..at.checked_add(len).ok_or(Refused::Asked)?;
                if !at.is_multiple_of(align) {
                    return Err(Refused::Asked);
                }
                if self.held_in(&range) {
                    let taken = self
                        .reservations
                        .range(..range.end)
                        .next_back()
                        .is_some_and(|(_, held)| held.end > at);
                    if taken {
                        return Err(Refused::Taken);
                    }
                } else {
                    if !at.is_multiple_of(os::GRAN) {
                        return Err(Refused::Asked);
                    }
                    os::placeholder(at, len).map_err(|refused| match refused {
                        Refused::Kernel(code) if code == 183 || code == 487 => Refused::Taken,
                        other => other,
                    })?;
                }
                at
            }
            Place::Within { lowest, highest } => {
                let inside = self
                    .holds
                    .iter()
                    .filter_map(|hold| {
                        let (a, b) = (hold.start.max(lowest), hold.end.min(highest));
                        (a < b).then(|| first_gap(&self.taken_in(a, b), a, b, align, len))?
                    })
                    .min();
                match inside {
                    Some(at) => at,
                    None => {
                        let mut lowest = lowest;
                        let mut made = None;
                        for _ in 0..8 {
                            let at = os::find_free(lowest, highest, align, len).ok_or(Refused::NoRoom)?;
                            match os::placeholder(at, len) {
                                Ok(_) => {
                                    made = Some(at);
                                    break;
                                }
                                Err(Refused::Kernel(code)) if code == 183 || code == 487 => {
                                    lowest = at + os::GRAN;
                                }
                                Err(other) => return Err(other),
                            }
                        }
                        made.ok_or(Refused::NoRoom)?
                    }
                }
            }
        };
        self.store_changes.insert(base, Self::store_generation());
        self.reservations.insert(
            base,
            Held {
                end: base + len,
                owner,
                shell,
                watch: None,
            },
        );
        self.runs.insert(
            base,
            Run {
                end: base + len,
                ..RESERVED
            },
        );
        bits::gone(base..base + len);
        Ok(base)
    }

    fn give_back(&mut self, base: usize, end: usize) -> Result<(), Refused> {
        if self.held_in(&(base..end)) {
            self.views_unmap(base, end, true)
        } else {
            self.views_unmap(base, end, false)?;
            // Free each placeholder piece in the range.
            let mut cur = base;
            while cur < end {
                let Some(piece) = os::query(cur) else { return Err(Refused::kernel()) };
                if piece.kind != PieceKind::Placeholder || piece.base != cur || piece.end() > end {
                    return Err(Refused::kernel());
                }
                if !os::free_piece(cur) {
                    return Err(Refused::kernel());
                }
                cur = piece.end();
            }
            Ok(())
        }
    }

    fn replacing(&self, range: Range<usize>) -> Method {
        let faults = self.any(range, |run| run.state == State::Committed && run.method == Method::Faults);
        if faults { Method::Faults } else { Method::Kernel }
    }

    fn forget(&mut self, base: usize, end: usize) {
        bits::gone(base..end);
        self.store_changes.extract_if(base..end, |_, _| true).for_each(drop);
        let held = self.reservations.remove(&base);
        if held.is_some_and(|held| held.watch.is_some()) {
            dirty::released();
        }
        let starts: Vec<(usize, Run)> = self
            .runs
            .range(base..end)
            .map(|(&start, &run)| (start, run))
            .collect();
        for (start, run) in starts {
            if run.state == State::Committed {
                dirty::gone(start, run.end);
            }
            self.runs.remove(&start);
        }
    }

    pub fn release(&mut self, base: usize) -> Result<Released, Refused> {
        let held = *self.reservations.get(&base).ok_or(Refused::NotReserved)?;
        self.unpinned(&(base..held.end), None)?;
        if self.any(base..held.end, Run::shows) {
            return Err(Refused::Stores);
        }
        bits::gone(base..held.end);
        if let Err(refused) = self.give_back(base, held.end) {
            self.rebit(base..held.end);
            return Err(refused);
        }
        self.forget(base, held.end);
        Ok(Released::Now)
    }

    pub fn split(&mut self, range: Range<usize>) -> Result<(), Refused> {
        let (base, held) = self.holding(&range)?;
        if range.is_empty() || (range.start == base && range.end == held.end) {
            return Err(Refused::Shape);
        }
        if !range.start.is_multiple_of(PAGE) || !range.end.is_multiple_of(PAGE) {
            return Err(Refused::Asked);
        }
        if held.watch == Some(Faults::Every) {
            dirty::released();
        }
        for at in [range.start, range.end] {
            if at > base && at < held.end {
                self.cut(at);
                self.cut_store_change(at);
                let end = self
                    .reservations
                    .range(..at)
                    .next_back()
                    .map(|(_, before)| before.end)
                    .expect("inside the reservation");
                let start = *self.reservations.range(..at).next_back().expect("as above").0;
                self.reservations.get_mut(&start).expect("as above").end = at;
                self.reservations.insert(at, Held { end, ..held });
            }
        }
        Ok(())
    }

    pub fn join(&mut self, range: Range<usize>) -> Result<(), Refused> {
        let first = *self.reservations.get(&range.start).ok_or(Refused::NotReserved)?;
        if first.end >= range.end {
            return Err(Refused::Shape);
        }
        let mut parts = Vec::new();
        let mut next = first.end;
        let mut every = first.watch == Some(Faults::Every);
        while next < range.end {
            match self.reservations.get(&next) {
                Some(part) if (part.owner, part.shell) == (first.owner, first.shell) => {
                    let changes_watch = part.watch != first.watch
                        && [part.watch, first.watch].contains(&Some(Faults::Every));
                    if changes_watch && self.any(next..part.end, |run| run.state == State::Committed) {
                        return Err(Refused::Shape);
                    }
                    every |= part.watch == Some(Faults::Every);
                    parts.push(next);
                    next = part.end;
                }
                _ => return Err(Refused::Shape),
            }
        }
        if next != range.end {
            return Err(Refused::Shape);
        }
        if every {
            dirty::released();
        }
        for part in &parts {
            self.reservations.remove(part);
        }
        self.reservations.get_mut(&range.start).expect("found above").end = range.end;
        self.merge_around(range.start, range.end, &range);
        Ok(())
    }

    pub fn mark(&mut self, base: usize, shell: u64) -> Result<(), Refused> {
        let held = self.reservations.get_mut(&base).ok_or(Refused::NotReserved)?;
        held.shell = shell;
        Ok(())
    }

    // ---- runs ----

    fn cut(&mut self, at: usize) {
        if self.runs.contains_key(&at) {
            return;
        }
        let Some((&start, run)) = self.runs.range(..at).next_back() else {
            return;
        };
        if run.end <= at {
            return;
        }
        let tail = Run {
            source: run.source.skip(at - start),
            ..*run
        };
        self.runs.get_mut(&start).expect("just found").end = at;
        self.runs.insert(at, tail);
    }

    fn rebit(&self, range: Range<usize>) {
        bits::gone(range.clone());
        let first = self.runs.range(..=range.start).next_back();
        for (&start, run) in first.into_iter().chain(self.runs.range(range.start + 1..range.end)) {
            if run.end > range.start && (run.readable() || run.shown()) {
                let piece = start.max(range.start)..run.end.min(range.end);
                let owner = self.owner(piece.start);
                bits::row(piece, run.readable(), run.shown(), owner);
            }
        }
    }

    fn owner(&self, at: usize) -> Owner {
        self.reservation(at).map_or(Owner::Ours, |held| held.owner)
    }

    fn any(&self, range: Range<usize>, is: impl Fn(&Run) -> bool) -> bool {
        let first = self.runs.range(..=range.start).next_back();
        first
            .into_iter()
            .chain(self.runs.range(range.start + 1..range.end))
            .any(|(_, run)| run.end > range.start && is(run))
    }

    fn runs_over(&mut self, range: &Range<usize>) -> Vec<(usize, Run)> {
        self.cut(range.start);
        self.cut(range.end);
        self.runs.range(range.clone()).map(|(&start, &run)| (start, run)).collect()
    }

    fn set(&mut self, at: usize, end: usize, kind: Run, inside: &Range<usize>) {
        self.cut(at);
        self.cut(end);
        let over: Vec<usize> = self.runs.range(at..end).map(|(&start, _)| start).collect();
        for start in over {
            self.runs.remove(&start);
        }
        bits::row(at..end, kind.readable(), kind.shown(), self.owner(at));
        let mut start = at;
        let mut run = Run { end, ..kind };
        if at > inside.start
            && let Some((&before, prev)) = self.runs.range(..at).next_back()
            && prev.end == at
            && prev.joins(before, &run)
        {
            start = before;
            run.source = prev.source;
        }
        if end < inside.end
            && let Some(next) = self.runs.get(&end).copied()
            && run.joins(start, &next)
        {
            self.runs.remove(&end);
            run.end = next.end;
        }
        self.runs.insert(start, run);
    }

    fn merge_around(&mut self, at: usize, end: usize, inside: &Range<usize>) {
        let starts: Vec<usize> = self.runs.range(at..=end).map(|(&start, _)| start).collect();
        for start in starts {
            if start <= inside.start || start >= inside.end {
                continue;
            }
            let Some(run) = self.runs.get(&start).copied() else {
                continue;
            };
            if let Some((&before, prev)) = self.runs.range(..start).next_back()
                && prev.end == start
                && prev.joins(before, &run)
            {
                self.runs.remove(&start);
                self.runs.get_mut(&before).expect("just found").end = run.end;
            }
        }
    }

    /// Gives a committed run `access`, remapping a store run when its access crosses None.
    fn reach_run(&mut self, start: usize, run: &Run, access: Access) -> Result<(), Refused> {
        let end = run.end;
        let Source::Store { store, offset } = run.source else {
            return os::protect_range(start, end, access.prot()).map_err(|(error, _)| error);
        };
        if access == Access::None {
            // Reserved placeholders read as nothing.
            return self.views_unmap(start, end, false);
        }
        if run.access == Access::None {
            let (section, pieces) = {
                let stored = self.stored(store)?;
                if stored.pages.homed {
                    return Err(Refused::Stores);
                }
                (stored.section, stored.pieces(start, end - start, offset)?)
            };
            let handle = self.section_handle(section)?;
            let _ = handle;
            for piece in &pieces {
                let prot = access.prot();
                self.map_section_views(
                    piece.at,
                    piece.len,
                    section,
                    piece.page + piece.within as u64,
                    prot,
                )?;
            }
            return Ok(());
        }
        os::protect_range(start, end, access.prot()).map_err(|(error, _)| error)
    }

    pub fn commit(&mut self, at: usize, len: usize, access: Access) -> Result<(), Refused> {
        let range = pages(at, len)?;
        let (base, held) = self.holding(&range)?;
        self.unpinned(&range, Some(access))?;
        let inside = base..held.end;
        let mut done: Vec<(usize, Run)> = Vec::new();
        if access == Access::None {
            bits::unreadable(range.clone());
        }
        for (start, run) in self.runs_over(&range) {
            let n = run.end - start;
            let mut method = run.method;
            let ok = if run.state == State::Committed {
                self.reach_run(start, &run, access)
                    .map(|()| {
                        if run.method == Method::Faults {
                            method = Method::Faults;
                        }
                    })
            } else {
                self.commit_anonymous(start, n, access)
            };
            if let Err(refused) = ok {
                for (start, run) in done.into_iter().rev() {
                    if run.state == State::Committed {
                        let _ = self.reach_run(start, &run, run.access);
                    } else {
                        dirty::gone(start, run.end);
                        let _ = self.views_unmap(start, run.end, true);
                    }
                    self.set(start, run.end, run, &inside);
                }
                self.merge_around(range.start, range.end, &inside);
                self.rebit(range);
                return Err(refused);
            }
            let (source, method) = match run.state {
                State::Committed => (run.source, method),
                State::Reserved => (Source::Anonymous, Method::Kernel),
            };
            let committed = Run {
                end: run.end,
                state: State::Committed,
                access,
                source,
                method,
                published: run.published,
            };
            self.set(start, run.end, committed, &inside);
            if let Some(watch) = held.watch {
                if run.state == State::Committed {
                    dirty::reprotected(start, run.end, access);
                } else {
                    let refused = dirty::committed(start, run.end, watch, access);
                    for part in refused {
                        self.watched_by(part, Method::Faults, &inside);
                    }
                }
            }
            done.push((start, run));
        }
        Ok(())
    }

    pub fn decommit(&mut self, at: usize, len: usize) -> Result<(), Refused> {
        let range = pages(at, len)?;
        let (base, held) = self.holding(&range)?;
        self.unpinned(&range, None)?;
        if self.any(range.clone(), Run::shows) {
            return Err(Refused::Stores);
        }
        bits::unreadable(range.clone());
        if let Err(refused) = self.views_unmap(range.start, range.end, true) {
            self.rebit(range);
            return Err(refused);
        }
        self.set(range.start, range.end, RESERVED, &(base..held.end));
        Ok(())
    }

    pub fn protect(&mut self, at: usize, len: usize, access: Access) -> Result<Access, Refused> {
        let range = pages(at, len)?;
        let (base, held) = self.holding(&range)?;
        let inside = base..held.end;
        self.unpinned(&range, Some(access))?;
        if self.any(range.clone(), |run| run.state != State::Committed) {
            return Err(Refused::NotCommitted);
        }
        let runs = self.runs_over(&range);
        let old = runs[0].1.access;
        if access == Access::None {
            bits::unreadable(range.clone());
        }
        for &(start, run) in &runs {
            let method = match self.reach_run(start, &run, access) {
                Ok(()) => {
                    if held.watch.is_some() {
                        dirty::reprotected(start, run.end, access);
                    }
                    run.method
                }
                Err(refused) => {
                    self.merge_around(range.start, range.end, &inside);
                    self.rebit(range);
                    return Err(refused);
                }
            };
            self.set(start, run.end, Run { access, method, ..run }, &inside);
        }
        Ok(old)
    }

    fn covering(&self, range: &Range<usize>) -> Result<Vec<Range<usize>>, Refused> {
        let (&first, held) = self
            .reservations
            .range(..=range.start)
            .next_back()
            .filter(|(_, held)| range.start < held.end)
            .ok_or(Refused::NotReserved)?;
        let mut parts = Vec::new();
        parts.push(first..held.end);
        let mut next = held.end;
        while next < range.end {
            let end = self.reservations.get(&next).ok_or(Refused::NotReserved)?.end;
            parts.push(next..end);
            next = end;
        }
        Ok(parts)
    }

    pub fn reservation(&self, at: usize) -> Option<Reservation> {
        let (&base, held) = self.reservations.range(..=at).next_back()?;
        (at < held.end).then_some(Reservation {
            range: base..held.end,
            owner: held.owner,
            shell: held.shell,
        })
    }

    fn watch_at(&self, base: usize) -> Option<Faults> {
        self.reservations.get(&base).and_then(|held| held.watch)
    }

    pub fn watched(&self, at: usize) -> Option<(Range<usize>, Faults)> {
        let (&base, held) = self.reservations.range(..=at).next_back()?;
        let watch = held.watch.filter(|_| at < held.end)?;
        Some((base..held.end, watch))
    }

    pub(crate) fn watched_with_shell(&self, at: usize) -> Option<(Range<usize>, Faults, u64)> {
        let (&base, held) = self.reservations.range(..=at).next_back()?;
        let watch = held.watch.filter(|_| at < held.end)?;
        Some((base..held.end, watch, held.shell))
    }

    pub(super) fn set_watch(&mut self, base: usize, watch: Faults) -> Result<Range<usize>, Refused> {
        let held = self.reservations.get_mut(&base).ok_or(Refused::NotReserved)?;
        held.watch = Some(watch);
        Ok(base..held.end)
    }

    pub(super) fn watched_by(&mut self, range: Range<usize>, method: Method, inside: &Range<usize>) {
        for (start, run) in self.runs_over(&range) {
            self.set(start, run.end, Run { method, ..run }, inside);
        }
        self.merge_around(range.start, range.end, inside);
    }

    pub fn next_reservation(&self, at: usize) -> Option<usize> {
        self.reservations.range(at.checked_add(1)?..).next().map(|(&base, _)| base)
    }

    pub fn around(&self, at: usize) -> Around {
        let ends = self
            .reservations
            .range(..=at)
            .rev()
            .map(|(_, held)| held.end)
            .take(2)
            .chain(self.holds.iter().map(|hold| hold.end));
        let starts = self
            .reservations
            .range(at.saturating_add(1)..)
            .map(|(&base, _)| base)
            .take(1)
            .chain(self.holds.iter().map(|hold| hold.start));
        Around {
            held: self.holds.iter().find(|hold| hold.contains(&at)).cloned(),
            before: ends.filter(|&end| end <= at).max().unwrap_or(0),
            after: starts.filter(|&start| start > at).min().unwrap_or(usize::MAX),
        }
    }

    pub fn query(&self, at: usize) -> Option<Info> {
        let reservation = self.reservation(at)?;
        let (&start, run) = self.runs.range(..=at).next_back()?;
        Some(Info {
            reservation,
            run: start..run.end,
            state: run.state,
            access: run.access,
            source: run.source,
            method: run.method,
        })
    }

    pub fn over(&self, range: Range<usize>) -> Vec<Row> {
        self.rows_over(range).collect()
    }

    pub(super) fn rows_over(&self, range: Range<usize>) -> impl Iterator<Item = Row> {
        let start = (!range.is_empty()).then_some(range.start);
        let first = start.and_then(|at| self.runs.range(..=at).next_back());
        let rest = start.into_iter().flat_map(move |at| self.runs.range(at + 1..range.end));
        first
            .into_iter()
            .chain(rest)
            .filter(move |(_, run)| run.end > range.start)
            .filter_map(move |(&start, run)| {
                let (_, held) = self.reservations.range(..=start).next_back()?;
                Some(Row {
                    range: start.max(range.start)..run.end.min(range.end),
                    state: run.state,
                    access: run.access,
                    source: run.source.skip(range.start.saturating_sub(start)),
                    method: run.method,
                    owner: held.owner,
                    shell: held.shell,
                })
            })
    }

    pub fn anonymous(&self, range: Range<usize>) -> Anonymous {
        let mut sum = Anonymous::default();
        let across = self.runs.range(..range.start).next_back();
        for (&start, run) in across.into_iter().chain(self.runs.range(range.clone())) {
            if run.state != State::Committed || run.source != Source::Anonymous || run.end <= range.start {
                continue;
            }
            let Some((_, held)) = self.reservations.range(..=start).next_back() else {
                continue;
            };
            let len = run.end.min(range.end) - start.max(range.start);
            match held.owner {
                Owner::Title => sum.title += len,
                Owner::Image => sum.image += len,
                Owner::Ours => sum.ours += len,
            }
        }
        sum
    }

    pub fn walk(&self, from: usize, most: usize) -> (Vec<Row>, Option<usize>) {
        let across = self.runs.range(..from).next_back();
        let mut runs = across
            .filter(|(_, run)| run.end > from)
            .into_iter()
            .chain(self.runs.range(from..));
        let mut rows = Vec::new();
        let mut reached = None;
        let mut around: Option<&Held> = None;
        for (&start, run) in runs.by_ref().take(most) {
            reached = Some(run.end);
            if around.is_none_or(|held| start >= held.end) {
                let held = self.reservations.range(..=start).next_back();
                around = held.map(|(_, held)| held).filter(|held| start < held.end);
            }
            let Some(held) = around else {
                continue;
            };
            rows.push(Row {
                range: start.max(from)..run.end,
                state: run.state,
                access: run.access,
                source: run.source.skip(from.saturating_sub(start)),
                method: run.method,
                owner: held.owner,
                shell: held.shell,
            });
        }
        (rows, reached.filter(|_| runs.next().is_some()))
    }

    pub fn holds(&self) -> Vec<Range<usize>> {
        self.holds.clone()
    }

    // ---- pins ----

    fn held_over(&self, range: &Range<usize>, by: impl Fn(PinKind) -> bool) -> bool {
        self.pins.iter().any(|hold| overlaps(&hold.range, range) && by(hold.kind))
    }

    pub(super) fn unpinned(&mut self, range: &Range<usize>, keeps: Option<Access>) -> Result<(), Refused> {
        let pinned = self.held_over(range, |kind| {
            matches!(kind, PinKind::Pin(needs) if keeps.is_none_or(|keeps| !gives(keeps, needs)))
        });
        if pinned {
            self.waiting = Some(range.clone());
            return Err(Refused::Pinned);
        }
        Ok(())
    }

    fn pin_held(&mut self, ranges: &[Range<usize>], kind: PinKind) -> u64 {
        self.next_hold += 1;
        let id = self.next_hold;
        let thread = std::thread::current().id();
        self.pins.extend(ranges.iter().map(|range| PinHold {
            id,
            range: range.clone(),
            kind,
            thread,
        }));
        id
    }

    fn claimed_here(&self) -> bool {
        let here = std::thread::current().id();
        self.pins.iter().any(|hold| hold.kind == PinKind::Claim && hold.thread == here)
    }

    fn pinnable(&self, range: &Range<usize>, access: Access) -> Result<(), Refused> {
        let rows = self.over(range.clone());
        let mut at = range.start;
        for row in &rows {
            if row.range.start != at {
                return Err(Refused::NotReserved);
            }
            let readable = row.state == State::Committed
                && row.access != Access::None
                && row.source != Source::Nothing;
            if !readable || !gives(row.access, access) {
                return Err(Refused::NotCommitted);
            }
            at = row.range.end;
        }
        if at == range.end { Ok(()) } else { Err(Refused::NotReserved) }
    }

    // ---- stores ----

    /// Changes after each store mapping is installed, replaced or removed.
    pub fn store_generation() -> u64 {
        super::dirty::store_generation()
    }

    fn stored(&self, store: Store) -> Result<&Stored, Refused> {
        self.stores
            .get(store.0 as usize)
            .and_then(Option::as_ref)
            .ok_or(Refused::Asked)
    }

    fn stored_mut(&mut self, store: Store) -> Result<&mut Stored, Refused> {
        self.stores
            .get_mut(store.0 as usize)
            .and_then(Option::as_mut)
            .ok_or(Refused::Asked)
    }

    pub fn store(&mut self, pages: Pages) -> Result<Store, Refused> {
        let (fd, ours) = (pages.fd, pages.ours);
        let stored = self.stored_as(pages);
        if stored.is_err() && ours {
            crate::sys::desc::close(fd);
        }
        stored
    }

    fn stored_as(&mut self, pages: Pages) -> Result<Store, Refused> {
        let count = pages.bytes.div_ceil(pages.grain.max(1));
        if pages.bytes == 0
            || !pages.bytes.is_multiple_of(PAGE)
            || !pages.grain.is_power_of_two()
            || pages.grain < PAGE
            || pages.offsets.len() != count
        {
            return Err(Refused::Asked);
        }
        // Resolve the descriptor to a section handle; a plain file gets a section made for it.
        let raw = crate::sys::desc::handle(pages.fd).ok_or(Refused::Asked)?;
        let section_handle = match crate::sys::desc::kind_of(pages.fd) {
            Some(crate::sys::desc::Kind::File) => {
                let created = unsafe {
                    windows_sys::Win32::System::Memory::CreateFileMappingW(
                        raw,
                        std::ptr::null(),
                        windows_sys::Win32::System::Memory::PAGE_READWRITE,
                        0,
                        0,
                        std::ptr::null(),
                    )
                };
                if created.is_null() {
                    return Err(Refused::kernel());
                }
                created
            }
            _ => raw,
        };
        let section = self.add_section(section_handle, 1);
        let mut stored = Stored {
            shown: vec![0; count],
            window: 0,
            views: Views::default(),
            pages,
            section,
        };
        if stored.pages.window {
            let grain = stored.pages.grain;
            let align = grain.min(2 << 20);
            match Self::placeholder_anywhere(stored.pages.bytes, align) {
                Ok(window) => stored.window = window,
                Err(error) => {
                    self.drop_section_ref(section);
                    return Err(error);
                }
            }
            for page in 0..count {
                if let Err(refused) = self.window_page_of(&stored, page) {
                    let window = stored.window;
                    let bytes = stored.pages.bytes;
                    let _ = self.views_unmap(window, window + bytes, false);
                    let mut cur = window;
                    while cur < window + bytes {
                        let Some(piece) = os::query(cur) else { break };
                        if piece.kind != PieceKind::Placeholder || piece.base != cur || !os::free_piece(cur) {
                            break;
                        }
                        cur = piece.end();
                    }
                    self.drop_section_ref(section);
                    return Err(refused);
                }
            }
        }
        let free = self.stores.iter().position(Option::is_none);
        let id = free.unwrap_or(self.stores.len());
        if id == self.stores.len() {
            self.stores.push(Some(stored));
        } else {
            self.stores[id] = Some(stored);
        }
        Ok(Store(id as u32))
    }

    fn window_page_of(&mut self, stored: &Stored, page: usize) -> Result<(), Refused> {
        if stored.window == 0 {
            return Ok(());
        }
        let at = stored.window + page * stored.pages.grain;
        let len = stored.page_len(page);
        let section = stored.section;
        match stored.pages.offsets[page] {
            Some(first) => {
                let handle = self.section_handle(section)?;
                let _ = handle;
                self.map_section_views(at, len, section, first, os::prot(Access::ReadWrite))
            }
            None => {
                // Show nothing: a placeholder.
                self.views_unmap(at, at + len, false)
            }
        }
    }

    fn window_page(&mut self, store: Store, page: usize) -> Result<(), Refused> {
        let stored = self.stored(store)?;
        if stored.window == 0 {
            return Ok(());
        }
        // Copy what is needed to call window_page_of without holding a borrow.
        let at = stored.window + page * stored.pages.grain;
        let len = stored.page_len(page);
        let section = stored.section;
        let offset = stored.pages.offsets[page];
        match offset {
            Some(first) => self.map_section_views(at, len, section, first, os::prot(Access::ReadWrite)),
            None => self.views_unmap(at, at + len, false),
        }
    }

    pub fn close(&mut self, store: Store) -> Result<(), Refused> {
        let stored = self.stored(store)?;
        if stored.shown.iter().any(|&bytes| bytes != 0) {
            return Err(Refused::Stores);
        }
        let window = stored.window;
        let bytes = stored.pages.bytes;
        let section = stored.section;
        let fd = stored.pages.fd;
        let ours = stored.pages.ours;
        if window != 0 {
            self.views_unmap(window, window + bytes, false)?;
            let mut cur = window;
            while cur < window + bytes {
                let Some(piece) = os::query(cur) else { break };
                if piece.kind != PieceKind::Placeholder || piece.base != cur {
                    break;
                }
                if !os::free_piece(cur) {
                    break;
                }
                cur = piece.end();
            }
        }
        self.stores[store.0 as usize] = None;
        self.drop_section_ref(section);
        if ours {
            crate::sys::desc::close(fd);
        }
        Ok(())
    }

    pub fn showing(&self, store: Store, offset: u64, len: usize) -> Result<Vec<Range<usize>>, Refused> {
        let mut shown: Vec<_> = self.views_of(store, offset, len)?.collect();
        shown.sort_unstable_by_key(|range| range.start);
        Ok(shown)
    }

    fn views_of(
        &self,
        store: Store,
        offset: u64,
        len: usize,
    ) -> Result<impl Iterator<Item = Range<usize>> + '_, Refused> {
        let stored = self.stored(store)?;
        let to = offset.checked_add(len as u64).ok_or(Refused::Asked)?;
        Ok(stored.views.over(offset, to).map(move |(o, a, l)| {
            let (lo, hi) = (o.max(offset), (o + l as u64).min(to));
            a + (lo - o) as usize..a + (hi - o) as usize
        }))
    }

    pub fn aliases(&self, range: Range<usize>) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        for row in self.rows_over(range) {
            if let Source::Store { store, offset } = row.source
                && let Ok(views) = self.views_of(store, offset, row.range.len())
            {
                out.extend(views.filter(|v| !row.range.contains(&v.start)));
            }
        }
        out
    }

    pub fn shown_bytes(&self, store: Store) -> Result<usize, Refused> {
        Ok(self.stored(store)?.shown.iter().sum())
    }

    pub fn window(&self, store: Store) -> Option<usize> {
        self.stored(store).ok().map(|stored| stored.window).filter(|&window| window != 0)
    }

    pub fn page_gone(&mut self, store: Store, page: usize) -> Result<(), Refused> {
        let stored = self.stored_mut(store)?;
        if page >= stored.shown.len() {
            return Err(Refused::Asked);
        }
        if stored.shown[page] != 0 {
            return Err(Refused::Stores);
        }
        stored.pages.offsets[page] = None;
        self.window_page(store, page)
    }

    pub fn page_back(&mut self, store: Store, page: usize, offset: u64) -> Result<(), Refused> {
        let stored = self.stored_mut(store)?;
        if page >= stored.shown.len() {
            return Err(Refused::Asked);
        }
        stored.pages.offsets[page] = Some(offset);
        self.window_page(store, page)
    }

    fn uncount(&mut self, rows: &[Row]) {
        for row in rows {
            if let Source::Store { store, offset } = row.source
                && let Ok(stored) = self.stored_mut(store)
            {
                stored.count(offset, row.range.start, row.range.len(), false);
            }
        }
    }

    fn store_change(&self, at: usize) -> u64 {
        let (_, &generation) = self.store_changes.range(..=at).next_back().expect("inside a reservation");
        generation
    }

    pub(super) fn cut_store_change(&mut self, at: usize) {
        self.store_changes.insert(at, self.store_change(at));
    }

    pub(in crate::mem) fn store_span(&self, at: usize, end: usize, snapshot: Option<u64>) -> (usize, bool) {
        let Some(snapshot) = snapshot.filter(|&s| s != Self::store_generation()) else {
            return (end, false);
        };
        let changed = self.store_change(at) > snapshot;
        let stop = self
            .store_changes
            .range(at + 1..end)
            .find(|&(_, &generation)| (generation > snapshot) != changed)
            .map_or(end, |(&start, _)| start);
        (stop, changed)
    }

    fn record(&mut self, range: &Range<usize>, run: Run) -> Result<(), Refused> {
        let generation = Self::store_generation() + 1;
        for part in self.covering(range)? {
            let (start, end) = (range.start.max(part.start), range.end.min(part.end));
            let source = run.source.skip(start - range.start);
            self.set(start, end, Run { source, ..run }, &part);
            if end < part.end {
                self.cut_store_change(end);
            }
            self.store_changes.extract_if(start + 1..end, |_, _| true).for_each(drop);
            self.store_changes.insert(start, generation);
            if run.state == State::Committed
                && let Some(watch) = self.watch_at(part.start)
            {
                for refused in dirty::committed(start, end, watch, run.access) {
                    self.watched_by(refused, Method::Faults, &part);
                }
            }
        }
        dirty::bump_store_generation(generation);
        Ok(())
    }

    fn faulted(rows: &[Row]) -> Method {
        let faults = rows.iter().any(|row| row.state == State::Committed && row.method == Method::Faults);
        if faults { Method::Faults } else { Method::Kernel }
    }

    fn gone_rows(rows: &[Row]) {
        for row in rows {
            if row.state == State::Committed {
                dirty::gone(row.range.start, row.range.end);
            }
        }
    }

    pub fn map(
        &mut self,
        at: usize,
        len: usize,
        store: Store,
        offset: u64,
        access: Access,
    ) -> Result<(), Refused> {
        self.map_as(at, len, store, offset, access, true)
    }

    pub fn map_unpublished(
        &mut self,
        at: usize,
        len: usize,
        store: Store,
        offset: u64,
        access: Access,
    ) -> Result<(), Refused> {
        self.map_as(at, len, store, offset, access, false)
    }

    pub fn publish(&mut self, at: usize, len: usize) -> Result<(), Refused> {
        let range = pages(at, len)?;
        let first = self.runs.range(..=range.start).next_back();
        let unpublished: Vec<Range<usize>> = first
            .into_iter()
            .chain(self.runs.range(range.start + 1..range.end))
            .filter(|(_, run)| run.end > range.start && run.shows() && !run.published)
            .map(|(&start, run)| start.max(range.start)..run.end.min(range.end))
            .collect();
        for piece in unpublished {
            self.cut(piece.start);
            self.cut(piece.end);
            let Some(run) = self.runs.get_mut(&piece.start) else {
                continue;
            };
            run.published = true;
            bits::shown_on(piece.clone());
            if let Some((&base, held)) = self.reservations.range(..=piece.start).next_back() {
                let inside = base..held.end;
                self.merge_around(piece.start, piece.end, &inside);
            }
        }
        Ok(())
    }

    fn map_as(
        &mut self,
        at: usize,
        len: usize,
        store: Store,
        offset: u64,
        access: Access,
        publish: bool,
    ) -> Result<(), Refused> {
        let range = pages(at, len)?;
        if range.start != at || range.len() != len || !(offset as usize).is_multiple_of(PAGE) {
            return Err(Refused::Asked);
        }
        let _parts = self.covering(&range)?;
        self.unpinned(&range, None)?;
        let before = self.over(range.clone());
        let (section, pieces) = {
            let stored = self.stored(store)?;
            if (offset as usize)
                .checked_add(len)
                .is_none_or(|end| end > stored.pages.bytes)
            {
                return Err(Refused::Asked);
            }
            (stored.section, stored.pieces(at, len, offset)?)
        };
        let mut done = 0;
        let mut refused = None;
        bits::gone(range.clone());
        if access == Access::None {
            if let Err(error) = self.views_unmap(at, at + len, true) {
                self.rebit(range);
                return Err(error);
            }
            done = len;
        } else {
            for piece in &pieces {
                let offset = piece.page + piece.within as u64;
                if let Err(error) = self.map_section_views(piece.at, piece.len, section, offset, access.prot()) {
                    refused = Some(error);
                    break;
                }
                done += piece.len;
            }
        }
        let shown = at..at + done;
        if done != 0 {
            let replaced: Vec<Row> = before
                .into_iter()
                .filter(|row| row.range.start < shown.end)
                .map(|row| Row {
                    range: row.range.start..row.range.end.min(shown.end),
                    ..row
                })
                .collect();
            Self::gone_rows(&replaced);
            self.uncount(&replaced);
            self.stored_mut(store)?.count(offset, at, done, true);
            let run = Run {
                end: shown.end,
                state: State::Committed,
                access,
                source: Source::Store { store, offset },
                method: Method::Kernel,
                published: publish,
            };
            self.record(&shown, run)?;
        }
        if done != len {
            self.rebit(at + done..at + len);
        }
        refused.map_or(Ok(()), Err)
    }

    pub fn unmap(&mut self, at: usize, len: usize) -> Result<(), Refused> {
        let range = pages(at, len)?;
        self.covering(&range)?;
        self.unpinned(&range, None)?;
        let before = self.over(range.clone());
        let mapped = before.iter().any(|row| match row.source {
            Source::Nothing => false,
            Source::Store { .. } => row.access != Access::None,
            Source::Anonymous => true,
        });
        bits::gone(range.clone());
        if mapped && let Err(refused) = self.views_unmap(range.start, range.end, true) {
            self.rebit(range);
            return Err(refused);
        }
        Self::gone_rows(&before);
        self.uncount(&before);
        self.record(&range, RESERVED)
    }
}

static TABLE: Mutex<Table> = Mutex::new(Table::new());

thread_local! {
    static INSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Inside;

impl Drop for Inside {
    fn drop(&mut self) {
        INSIDE.with(|inside| inside.set(false));
    }
}

fn table() -> (MutexGuard<'static, Table>, Inside) {
    assert!(
        !INSIDE.with(|inside| inside.replace(true)),
        "a change of the title-memory table asked for the table again: it would wait for itself"
    );
    let inside = Inside;
    (TABLE.lock().unwrap_or_else(|e| e.into_inner()), inside)
}

pub fn transact<R>(mut change: impl FnMut(&mut Table) -> R) -> R {
    let (mut held, _inside) = table();
    loop {
        let out = change(&mut held);
        let Some(range) = held.waiting.take() else {
            return out;
        };
        drop(out);
        held = waited_out(held, &range);
    }
}

fn waited_out(mut held: MutexGuard<'static, Table>, range: &Range<usize>) -> MutexGuard<'static, Table> {
    while held.held_over(range, |kind| matches!(kind, PinKind::Pin(_))) {
        held = LET_GO.wait(held).unwrap_or_else(|e| e.into_inner());
    }
    held
}

pub fn with_table_held<R>(f: impl FnOnce() -> R) -> R {
    let (_held, _inside) = table();
    f()
}

pub fn hold(space: Range<usize>) -> Result<(), String> {
    transact(|table| table.hold(space.clone()))
}

pub fn reserve(place: Place, len: usize, align: usize, owner: Owner) -> Result<usize, Refused> {
    transact(|table| table.reserve(place, len, align, owner, 0))
}

pub fn release(base: usize) -> Result<Released, Refused> {
    transact(|table| table.release(base))
}

pub fn commit(at: usize, len: usize, access: Access) -> Result<(), Refused> {
    transact(|table| table.commit(at, len, access))
}

pub fn decommit(at: usize, len: usize) -> Result<(), Refused> {
    transact(|table| table.decommit(at, len))
}

pub fn protect(at: usize, len: usize, access: Access) -> Result<Access, Refused> {
    transact(|table| table.protect(at, len, access))
}

pub fn query(at: usize) -> Option<Info> {
    transact(|table| table.query(at))
}

pub fn reservation(at: usize) -> Option<Reservation> {
    transact(|table| table.reservation(at))
}

pub fn next_reservation(at: usize) -> Option<usize> {
    transact(|table| table.next_reservation(at))
}

pub fn around(at: usize) -> Around {
    transact(|table| table.around(at))
}

pub const WALKED: usize = 256;

pub fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    let mut next = Some(0);
    while let Some(from) = next {
        let (more, after) = transact(|table| table.walk(from, WALKED));
        rows.extend(more);
        next = after;
    }
    rows
}

pub fn holds() -> Vec<Range<usize>> {
    transact(|table| table.holds())
}

pub fn pin(at: usize, len: usize, access: Access) -> Result<Pin, Refused> {
    let range = pages(at, len)?;
    let (mut held, _inside) = table();
    debug_assert!(!held.claimed_here(), "a pin asked by a thread that holds a claim: it may wait for its own claim");
    while held.held_over(&range, |kind| kind == PinKind::Claim) {
        held = LET_GO.wait(held).unwrap_or_else(|e| e.into_inner());
    }
    held.pinnable(&range, access)?;
    let id = held.pin_held(std::slice::from_ref(&range), PinKind::Pin(access));
    Ok(Pin { id, range })
}

pub fn claim(ranges: &[Range<usize>]) -> Claim {
    let (mut held, _inside) = table();
    let here = std::thread::current().id();
    while held.pins.iter().any(|hold| {
        !(hold.kind == PinKind::Claim && hold.thread == here)
            && ranges.iter().any(|range| overlaps(&hold.range, range))
    }) {
        held = LET_GO.wait(held).unwrap_or_else(|e| e.into_inner());
    }
    let id = held.pin_held(ranges, PinKind::Claim);
    Claim { id }
}

fn let_go(id: u64) {
    let (mut held, _inside) = table();
    held.pins.retain(|hold| hold.id != id);
    drop(held);
    LET_GO.notify_all();
}

impl Pin {
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        let_go(self.id);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let_go(self.id);
    }
}

// ---- store functions ----

pub fn store(pages: Pages) -> Result<Store, Refused> {
    let mut pages = Some(pages);
    transact(|table| pages.take().map_or(Err(Refused::Asked), |pages| table.store(pages)))
}

/// A RAM store backed by a pagefile-backed section.
pub fn ram(bytes: usize, window: bool) -> Result<Store, Refused> {
    if bytes == 0 || !bytes.is_multiple_of(PAGE) {
        return Err(Refused::Asked);
    }
    let section = os::anonymous_section(bytes)?;
    let fd = crate::sys::desc::add_section(section, true);
    store(Pages {
        kind: Kind::Ram,
        fd,
        ours: true,
        bytes,
        grain: bytes.next_power_of_two().max(PAGE),
        offsets: vec![Some(0)],
        whole: false,
        window,
        homed: false,
    })
}

pub fn close(store: Store) -> Result<(), Refused> {
    transact(|table| table.close(store))
}

pub fn window(store: Store) -> Option<usize> {
    transact(|table| table.window(store))
}

pub fn showing(store: Store, offset: u64, len: usize) -> Result<Vec<Range<usize>>, Refused> {
    transact(|table| table.showing(store, offset, len))
}

pub fn shown_bytes(store: Store) -> Result<usize, Refused> {
    transact(|table| table.shown_bytes(store))
}

pub fn page_gone(store: Store, page: usize) -> Result<(), Refused> {
    transact(|table| table.page_gone(store, page))
}

pub fn page_back(store: Store, page: usize, offset: u64) -> Result<(), Refused> {
    transact(|table| table.page_back(store, page, offset))
}

pub fn map(at: usize, len: usize, store: Store, offset: u64, access: Access) -> Result<(), Refused> {
    transact(|table| table.map(at, len, store, offset, access))
}

pub fn map_unpublished(at: usize, len: usize, store: Store, offset: u64, access: Access) -> Result<(), Refused> {
    transact(|table| table.map_unpublished(at, len, store, offset, access))
}

pub fn publish(at: usize, len: usize) -> Result<(), Refused> {
    transact(|table| table.publish(at, len))
}

pub fn unmap(at: usize, len: usize) -> Result<(), Refused> {
    transact(|table| table.unmap(at, len))
}

#[allow(dead_code)]
fn _unused(_: c_void) {}
