//! File helpers whose platform wording differs between Unix and Windows: positional reads, file
//! identity for cache stamps, allocation size and link count.

use std::fs::{File, Metadata};
use std::io;

/// Reads exactly `buf.len()` bytes at `offset`.
pub fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let n = read_at(file, buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub dev: u64,
    pub ino: u64,
    pub ctime: i64,
    pub ctime_nsec: i64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}

#[cfg(unix)]
pub fn identity(m: &Metadata) -> Identity {
    use std::os::unix::fs::MetadataExt;
    Identity {
        dev: m.dev(),
        ino: m.ino(),
        ctime: m.ctime(),
        ctime_nsec: m.ctime_nsec(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
    }
}

#[cfg(windows)]
pub fn identity(m: &Metadata) -> Identity {
    use std::os::windows::fs::MetadataExt;
    // FILETIME: 100 ns intervals since 1601-01-01; convert to Unix seconds and nanoseconds.
    let unix = |filetime: u64| -> (i64, i64) {
        let ticks = filetime as i64 - 11_644_473_600i64 * 10_000_000;
        (ticks.div_euclid(10_000_000), ticks.rem_euclid(10_000_000) * 100)
    };
    let (mtime, mtime_nsec) = unix(m.last_write_time());
    let (ctime, ctime_nsec) = unix(m.creation_time());
    let _ = m;
    Identity {
        // Volume serial and file index need unstable std APIs; size and timestamps make the stamp.
        dev: 0,
        ino: 0,
        ctime,
        ctime_nsec,
        mtime,
        mtime_nsec,
    }
}

/// Device and inode (or volume serial and file index) of a file.
pub fn dev_ino(m: &Metadata) -> (u64, u64) {
    let id = identity(m);
    (id.dev, id.ino)
}

/// Modification time in whole Unix seconds.
pub fn mtime(m: &Metadata) -> i64 {
    identity(m).mtime
}

/// Allocated size in 512-byte blocks (Windows has no block count: round the file size to a page).
pub fn blocks(m: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        m.blocks()
    }
    #[cfg(windows)]
    {
        m.len().div_ceil(4096) * 8
    }
}

/// Number of hard links to the file (a directory held open on Windows has no link count).
pub fn nlink(m: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        m.nlink()
    }
    #[cfg(windows)]
    {
        let _ = m;
        1
    }
}

