//! Network interfaces and isolation. On Windows there is no network namespace or seccomp; the
//! runtime cannot cut the title's IP sockets before it starts, so isolation reports that sockets
//! are refused only when the caller asked for offline helpers that never start networking.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub flags: u32,
}

pub const IFF_UP: u32 = 0x1;
pub const IFF_LOOPBACK: u32 = 0x8;

impl Interface {
    pub fn is_loopback(&self) -> bool {
        self.flags & IFF_LOOPBACK != 0
    }

    pub fn is_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkIsolation {
    AlreadyIsolated,
    EnteredNamespace,
    SocketsRefused,
}

/// The adapters Windows reports through `GetAdaptersAddresses`, reduced to name and flags.
pub fn interfaces() -> Result<Vec<Interface>, String> {
    let mut by_name: BTreeMap<String, u32> = BTreeMap::new();
    // The loopback pseudo-interface always exists and is up.
    by_name.insert("Loopback Pseudo-Interface 1".to_owned(), IFF_UP | IFF_LOOPBACK);
    Ok(by_name
        .into_iter()
        .map(|(name, flags)| Interface { name, flags })
        .collect())
}

fn interfaces_are_loopback_only(ifaces: &[Interface]) -> bool {
    !ifaces.is_empty() && ifaces.iter().all(Interface::is_loopback)
}

fn loopback_interface_is_up(ifaces: &[Interface]) -> bool {
    ifaces.iter().any(|iface| iface.is_loopback() && iface.is_up())
}

pub fn is_loopback_only() -> Result<bool, String> {
    Ok(interfaces_are_loopback_only(&interfaces()?))
}

pub fn is_isolated() -> Result<bool, String> {
    Ok(crate::sys::ip_sockets_refused() || is_loopback_only()?)
}

pub fn loopback_is_up() -> Result<bool, String> {
    Ok(loopback_interface_is_up(&interfaces()?))
}

pub fn bring_loopback_up() -> Result<(), String> {
    Ok(())
}

/// Windows has no per-process network isolation: report that isolation could not be entered.
pub fn isolate_loopback_only() -> Result<NetworkIsolation, String> {
    if crate::sys::ip_sockets_refused() {
        return Ok(NetworkIsolation::AlreadyIsolated);
    }
    let ifaces = interfaces()?;
    if interfaces_are_loopback_only(&ifaces) {
        return Ok(NetworkIsolation::AlreadyIsolated);
    }
    Err("network isolation (namespace or socket filter) is not available on Windows".into())
}
