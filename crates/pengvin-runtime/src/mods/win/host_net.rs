//! The host network table (ABI v1.6) on Windows. On Linux a helper process owns the listening
//! sockets and passes their descriptors to the title; Windows has no descriptor passing between
//! processes yet, so a mod's listener request answers `-ENOSYS`.

use std::sync::OnceLock;

use pengvin_linux::host_sockets::HostSockets;

static HELPER: OnceLock<Option<HostSockets>> = OnceLock::new();

const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;

/// Starts the helper. Once; a helper that cannot start leaves listening answering `-ENOSYS`.
pub(super) fn start() {
    HELPER.get_or_init(|| match HostSockets::start() {
        Ok(helper) => Some(helper),
        Err(why) => {
            tracing::warn!("mods: no listeners on loopback for mods: {why}");
            None
        }
    });
}

/// A mod's listeners; nothing is bound on Windows yet.
pub(super) struct Listeners {
    allowed: bool,
}

impl Listeners {
    pub(super) fn new(allowed: bool) -> Self {
        Self { allowed }
    }

    fn listen(&self, port: u16, backlog: u32, out_port: *mut u16) -> i32 {
        if backlog > i32::MAX as u32 || !out_port.is_aligned() {
            return -EINVAL;
        }
        if !self.allowed {
            return -EACCES;
        }
        let _ = port;
        -ENOSYS
    }

    pub(super) fn close(&self) {}
}

pub(super) unsafe extern "C" fn listen_host_loopback_ffi(
    ctx: usize,
    port: u16,
    backlog: u32,
    out_port: *mut u16,
) -> i32 {
    // SAFETY: `ctx` is the mod's own context, as the host gave it.
    let Some(c) = (unsafe { super::mod_ctx(ctx) }) else {
        return -EINVAL;
    };
    c.host_net.listen(port, backlog, out_port)
}
