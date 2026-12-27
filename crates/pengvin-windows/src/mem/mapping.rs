use std::io;
use std::ops::Range;

use super::os;
use super::Access;
use crate::sys::page_size;

/// One anonymous mapping of our own (outside the title's table), over a placeholder replaced by
/// a pagefile-backed section view.
#[derive(Debug)]
pub struct Mapping {
    at: usize,
    len: usize,
    readable: bool,
    writable: bool,
}

impl Mapping {
    pub fn anonymous(len: usize, access: Access) -> io::Result<Mapping> {
        let len = len
            .checked_next_multiple_of(page_size())
            .filter(|&len| len > 0)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let base = os::placeholder(0, len).map_err(|refused| io::Error::from_raw_os_error(refused.errno()))?;
        let section = os::anonymous_section(len).map_err(|refused| io::Error::from_raw_os_error(refused.errno()))?;
        let mapped = os::map_view(section, base, 0, len, os::prot(access));
        os::close_handle(section);
        if let Err(refused) = mapped {
            let _ = os::free_piece(base);
            return Err(io::Error::from_raw_os_error(refused.errno()));
        }
        let (readable, writable) = slices(access);
        Ok(Mapping {
            at: base,
            len,
            readable,
            writable,
        })
    }

    /// Gives the pages of `range` (offsets into the mapping; the start page-aligned) `access`.
    pub fn protect(&mut self, range: Range<usize>, access: Access) -> io::Result<()> {
        if range.start > range.end || range.end > self.len {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        if range.is_empty() {
            return Ok(());
        }
        let (readable, writable) = slices(access);
        let prot = os::prot(access);
        let mut cur = self.at + range.start;
        let end = self.at + range.end;
        while cur < end {
            let Some(piece) = os::query(cur) else {
                self.readable &= readable;
                self.writable &= writable;
                return Err(io::Error::from_raw_os_error(487));
            };
            let stop = piece.end().min(end);
            if let Err(refused) = os::protect_piece(cur, stop - cur, prot) {
                self.readable &= readable;
                self.writable &= writable;
                return Err(io::Error::from_raw_os_error(refused.errno()));
            }
            cur = stop;
        }
        if range == (0..self.len) {
            (self.readable, self.writable) = (readable, writable);
        } else {
            self.readable &= readable;
            self.writable &= writable;
        }
        Ok(())
    }

    pub fn addr(&self) -> usize {
        self.at
    }

    pub fn as_slice(&self) -> Option<&[u8]> {
        // SAFETY: `len` bytes from `at` are this mapping's, readable (checked), private, and
        // written through Rust only by `as_mut_slice`, which needs `&mut self`.
        self.readable.then(|| unsafe { std::slice::from_raw_parts(self.at as *const u8, self.len) })
    }

    pub fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
        // SAFETY: as `as_slice`, writable too (checked), and `&mut self` makes this borrow the
        // only one.
        self.writable
            .then(|| unsafe { std::slice::from_raw_parts_mut(self.at as *mut u8, self.len) })
    }
}

fn slices(access: Access) -> (bool, bool) {
    (
        matches!(access, Access::Read | Access::ReadWrite),
        access == Access::ReadWrite,
    )
}

impl Drop for Mapping {
    fn drop(&mut self) {
        let _ = os::unmap_free(self.at);
    }
}
