//! The programs table (ABI v1.4) on Windows. On Linux a helper process starts programs for mods
//! and passes their pipes as descriptors; that helper does not exist natively yet, so `run`
//! answers `ENOSYS`.

use pengvin_mod::programs::{ProgramRun, ProgramStarted};

const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;

pub(super) fn start(_network: bool) {}

pub(super) unsafe extern "C" fn run(
    _ctx: usize,
    run: *const ProgramRun,
    started: *mut ProgramStarted,
) -> i32 {
    if run.is_null() || started.is_null() {
        return EINVAL;
    }
    ENOSYS
}
