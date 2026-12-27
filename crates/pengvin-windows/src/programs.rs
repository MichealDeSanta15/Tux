//! Helper child processes that run programs on behalf of the title. On Linux the helper is the
//! same executable started again with [`HELPER`] and talks over a `SOCK_SEQPACKET` socket pair
//! with file descriptors attached; Windows has no descriptor passing, so helpers are not started
//! from here yet.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::Path;

pub const HELPER: &str = "programs-helper";
pub const OFFLINE: &str = "offline";
pub const MOST_EXTRA: usize = 8;
pub const MOST_ARGUMENTS: usize = 64 << 10;

pub struct Started {
    pub pid: u32,
    pub output: File,
    pub errors: File,
    pub extra: Vec<File>,
}

pub struct Helper;

impl Helper {
    pub fn start(_exe: &Path, _args: &[&str]) -> io::Result<Helper> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "program helpers are not available on Windows yet"))
    }

    pub fn run(
        &self,
        _argv: &[&OsStr],
        _input: Option<&File>,
        _extra: usize,
        _network: bool,
    ) -> io::Result<Started> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "program helpers are not available on Windows yet"))
    }
}

pub fn serve(_offline: bool) -> ! {
    std::process::exit(1)
}
