//! CPU priority hints. On Linux this talks to a privileged helper that watches the title's
//! threads; on Windows thread priorities are set directly through `SetThreadPriority`, so the
//! helper is not used and the hints are recorded only.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::thread;

pub const FOLDERS: [&str; 2] = ["/run/pengvin-priority", "/run/host/run/pengvin-priority"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Hint {
    Usual = 0,
    Prompt = 1,
    Behind = 2,
}

const TIDS: usize = 1 << 22;
static KEPT: [AtomicU8; TIDS] = [const { AtomicU8::new(0) }; TIDS];
static ON: AtomicBool = AtomicBool::new(false);

fn change(tid: u32, change: impl Fn(u8) -> u8) {
    let Some(kept) = KEPT.get(tid as usize) else { return };
    kept.update(Ordering::AcqRel, Ordering::Acquire, change);
}

pub(crate) fn hint(tid: u32, hint: Hint) {
    change(tid, |was| was & !0x0f | hint as u8);
}

pub(crate) fn forget(tid: u32) {
    change(tid, |_| 0);
}

pub struct Awaited(u32);

/// A thread the title is waiting on: on Windows it already runs at the title's own priority,
/// so nothing else is raised here.
pub fn await_thread(tid: u32) -> Awaited {
    change(tid, |was| was.saturating_add(16));
    Awaited(tid)
}

impl Drop for Awaited {
    fn drop(&mut self) {
        change(self.0, |was| if was >= 16 { was - 16 } else { was });
    }
}

pub fn is_on() -> bool {
    ON.load(Ordering::Relaxed)
}

pub fn socket(folder: &str) -> PathBuf {
    Path::new(folder).join("1000.sock")
}

pub fn update(_program: &[u8]) -> Result<(), String> {
    Err("the CPU priority helper is not used on Windows".into())
}

pub fn ask(_docked: bool) -> io::Result<()> {
    let _ = thread::tid();
    Ok(())
}
