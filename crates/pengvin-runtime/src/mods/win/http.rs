//! The `http` table (ABI v1.6) on Windows. The Linux host fetches a URL in a helper process and
//! hands the answer's socket over; that transport does not exist natively, so a GET answers
//! `-ENOSYS` (or `-EACCES` for a mod whose package did not ask for the network).

use pengvin_mod::net::HttpGet;

const EACCES: i64 = 13;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;

/// A mod's GETs; none are made on Windows yet.
pub(super) struct Requests {
    allowed: bool,
}

impl Requests {
    pub(super) fn new(allowed: bool) -> Self {
        Self { allowed }
    }

    pub(super) fn cancel(&self, _handle: i64) {}

    pub(super) fn close(&self) {}
}

pub(super) unsafe extern "C" fn get_ffi(ctx: usize, request: *const HttpGet) -> i64 {
    if request.is_null() {
        return -EINVAL;
    }
    // SAFETY: `ctx` is the mod's own context, as the host gave it.
    let Some(c) = (unsafe { super::mod_ctx(ctx) }) else {
        return -EINVAL;
    };
    if !c.http.allowed {
        return -EACCES;
    }
    -ENOSYS
}

pub(super) unsafe extern "C" fn cancel_ffi(_ctx: usize, _handle: i64) {}
