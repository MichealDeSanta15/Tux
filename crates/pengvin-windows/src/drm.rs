//! GPU driver and display information. On Windows the Linux DRM (amdgpu/nouveau) queries do not
//! apply; connector and EDID helpers remain for callers that pass EDID bytes themselves.

use std::collections::HashMap;

pub type RawFd = i32;

pub fn nouveau_keep_page_tables(_fd: RawFd) -> bool {
    false
}

pub fn nouveau_keep_ram_in_l2(_fd: RawFd) -> bool {
    false
}

pub fn nouveau_lost_channels(_fd: RawFd) -> Option<u64> {
    None
}

pub fn nouveau_reused_bytes(_fd: RawFd) -> Option<u64> {
    None
}

pub fn nouveau_stray_bytes(_fd: RawFd) -> Option<u64> {
    None
}

pub fn nouveau_vram_used(_fd: RawFd) -> Option<u64> {
    None
}

pub fn nouveau_hold_max_clocks(_fd: RawFd) -> bool {
    false
}

pub fn nouveau_page_bytes(_fd: RawFd) -> Option<[u64; 3]> {
    None
}

pub fn nouveau_place_version(_fd: RawFd) -> Result<u64, i32> {
    Err(1)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmdgpuDeviceInfo {
    pub device_id: u32,
    pub chip_rev: u32,
    pub external_rev: u32,
    pub pci_rev: u32,
    pub family: u32,
}

pub fn amdgpu_device_info_at_pci(_pci_slot: &str) -> Option<AmdgpuDeviceInfo> {
    None
}

pub fn amdgpu_shares_ram_at_pci(_pci_slot: &str) -> Option<bool> {
    None
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectorInfo {
    /// Connector name, e.g. `\\.\DISPLAY1`.
    pub name: String,
    /// Value of the connector's VRR capability when known.
    pub vrr_capable: Option<bool>,
    /// Active refresh rate in Hz when the connector is currently driven.
    pub refresh_hz: Option<u32>,
}

pub fn parse_edid_monitor_name(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 || edid[..8] != [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00] {
        return None;
    }
    for wanted in [0xfc, 0xfe] {
        for offset in [54usize, 72, 90, 108] {
            let block = &edid[offset..offset + 18];
            if block[..4] == [0x00, 0x00, 0x00, wanted] {
                let raw = &block[5..18];
                let end = raw.iter().position(|&b| b == b'\n' || b == 0).unwrap_or(raw.len());
                let Ok(raw_text) = std::str::from_utf8(&raw[..end]) else {
                    continue;
                };
                let text = raw_text.trim();
                if !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
                    return Some(text.to_owned());
                }
            }
        }
    }
    None
}

/// Display names per connector. On Windows the display enumeration is done through DXGI by the
/// GPU layer; no DRM names exist.
pub fn connector_display_names() -> HashMap<String, String> {
    HashMap::new()
}

/// Connected display connectors. The Windows GPU layer enumerates outputs through DXGI; this
/// DRM-only view is empty.
pub fn connected_connectors() -> Vec<ConnectorInfo> {
    Vec::new()
}
