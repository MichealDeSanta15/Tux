//! Small cross-platform helpers for code written against Linux file and time APIs.

use std::fs::File;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

pub use pengvin_gpu::fsx::{Identity, identity};

/// A Unix timestamp in seconds.
pub type Time = i64;

/// The signal number that stands for a forced kill on this platform.
#[cfg(unix)]
pub const KILL_SIGNAL: i32 = libc::SIGKILL;
#[cfg(windows)]
pub const KILL_SIGNAL: i32 = 9;

/// The signal number for an abort (`SIGABRT` is 6 on Linux and in the crash reports' numbering).
pub const ABORT_SIGNAL: i32 = 6;

/// The Linux `futex` syscall number, which the crash reports' blocked-syscall tables name.
#[cfg(all(unix, target_arch = "x86_64"))]
pub const FUTEX_SYSCALL: u64 = libc::SYS_futex as u64;
#[cfg(not(all(unix, target_arch = "x86_64")))]
pub const FUTEX_SYSCALL: u64 = 202;

/// Positional read returning how many bytes were read.
pub fn read_at(file: &File, out: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        file.read_at(out, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt as _;
        file.seek_read(out, offset)
    }
}

/// Reads exactly `out.len()` bytes at `offset`.
pub fn read_exact_at(file: &File, out: &mut [u8], offset: u64) -> io::Result<()> {
    pengvin_gpu::fsx::read_exact_at(file, out, offset)
}

/// Writes all of `buf` at `offset`.
pub fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt as _;
        while !buf.is_empty() {
            match file.seek_write(buf, offset) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(written) => {
                    buf = &buf[written..];
                    offset += written as u64;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// Creates a directory symlink at `link` pointing to `target`.
pub fn symlink_dir(target: &std::path::Path, link: &std::path::Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
}

/// Creates a file symlink at `link` pointing to `target`.
pub fn symlink_file(target: &std::path::Path, link: &std::path::Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
}

/// The current Unix time in seconds.
pub fn now() -> Time {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as Time)
}

/// A local broken-down time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: i32,
    /// 1..=12
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// Minutes east of UTC.
    pub offset_minutes: i32,
}

impl LocalTime {
    pub fn month_name(&self) -> &'static str {
        const NAMES: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        NAMES[(self.month.clamp(1, 12) - 1) as usize]
    }

    /// The UTC offset as `+HHMM` / `-HHMM`.
    pub fn offset_text(&self) -> String {
        let minutes = self.offset_minutes;
        let sign = if minutes < 0 { '-' } else { '+' };
        let minutes = minutes.abs();
        format!("{sign}{:02}{:02}", minutes / 60, minutes % 60)
    }
}

#[cfg(unix)]
pub fn local_time(at: Time) -> Option<LocalTime> {
    let time = at as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer and time value; `localtime_r` is thread-safe.
    if unsafe { libc::localtime_r(&time, &mut tm) }.is_null() {
        return None;
    }
    Some(LocalTime {
        year: tm.tm_year + 1900,
        month: (tm.tm_mon + 1) as u32,
        day: tm.tm_mday as u32,
        hour: tm.tm_hour as u32,
        minute: tm.tm_min as u32,
        second: tm.tm_sec as u32,
        offset_minutes: (tm.tm_gmtoff / 60) as i32,
    })
}

#[cfg(windows)]
pub fn local_time(at: Time) -> Option<LocalTime> {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FileTimeToLocalFileTime(utc: *const FileTime, local: *mut FileTime) -> i32;
        fn FileTimeToSystemTime(file_time: *const FileTime, system: *mut SystemTime) -> i32;
    }
    const EPOCH_DIFFERENCE_SECONDS: i64 = 11_644_473_600;
    let ticks = (at + EPOCH_DIFFERENCE_SECONDS).checked_mul(10_000_000)?;
    if ticks < 0 {
        return None;
    }
    let ticks = ticks as u64;
    let utc = FileTime { low: ticks as u32, high: (ticks >> 32) as u32 };
    let mut local = FileTime::default();
    let mut broken = SystemTime::default();
    // SAFETY: all three are valid, writable pointers for the duration of each call.
    unsafe {
        if FileTimeToLocalFileTime(&utc, &mut local) == 0 {
            return None;
        }
        if FileTimeToSystemTime(&local, &mut broken) == 0 {
            return None;
        }
    }
    let local_ticks = (u64::from(local.high) << 32) | u64::from(local.low);
    let offset_minutes = ((i128::from(local_ticks) - i128::from(ticks)) / 600_000_000) as i32;
    Some(LocalTime {
        year: i32::from(broken.year),
        month: u32::from(broken.month),
        day: u32::from(broken.day),
        hour: u32::from(broken.hour),
        minute: u32::from(broken.minute),
        second: u32::from(broken.second),
        offset_minutes,
    })
}
