//! "Far" pages: title pages in slow card memory read through RAM copies on Linux. Windows'
//! Vulkan drivers expose no card memory the CPU maps directly, so nothing is covered here and
//! every query answers as if no far region exists.

use std::ops::Range;

pub const UNIT: usize = 64 << 10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    pub filled_pages: u64,
    pub moved_units: u64,
    pub opened_pages: u64,
    pub told_bytes: u64,
    pub found_bytes: u64,
    pub fault_ns: u64,
}

impl Work {
    pub fn since(self, before: Self) -> Self {
        Self {
            filled_pages: self.filled_pages.saturating_sub(before.filled_pages),
            moved_units: self.moved_units.saturating_sub(before.moved_units),
            opened_pages: self.opened_pages.saturating_sub(before.opened_pages),
            told_bytes: self.told_bytes.saturating_sub(before.told_bytes),
            found_bytes: self.found_bytes.saturating_sub(before.found_bytes),
            fault_ns: self.fault_ns.saturating_sub(before.fault_ns),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Standing {
    pub written_units: u64,
    pub direct_units: u64,
    pub written_pages: u64,
}

pub fn work() -> Option<Work> {
    None
}

pub fn standing() -> Option<Standing> {
    None
}

pub fn keep_writes(_on: fn() -> bool, _code: Vec<Range<usize>>) {}

pub fn counts() -> [usize; 2] {
    [0, 0]
}

pub fn cover(_at: Range<usize>, _twin: usize) -> Result<(), String> {
    Err("far pages are not available on Windows".into())
}

pub fn move_units(_from: usize, _to: usize, _len: usize) -> usize {
    0
}

pub fn lent(_spot: usize, _at: usize, _len: usize) {}

pub fn read_through(_at: usize, _len: usize, _through: bool) {}

pub fn end(_at: usize) -> Option<bool> {
    None
}

pub fn covers(_at: usize, _len: usize) -> bool {
    false
}

pub fn holds(_at: usize, _len: usize) -> bool {
    false
}

#[derive(Debug)]
pub struct Direct(usize);

pub fn direct(_at: usize) -> Option<Direct> {
    None
}

pub fn kept(_at: usize, _len: usize) -> Vec<Direct> {
    Vec::new()
}

pub fn open(_at: usize, _end: usize) {}

pub fn told(_at: usize, _len: usize) {}
