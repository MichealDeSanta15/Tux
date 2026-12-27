//! Gamepad enumeration and raw input. The Linux implementation reads evdev and hidraw nodes;
//! on Windows the pad state comes from XInput (see [`super::Controllers`]) and this module keeps
//! the same device description and output API for callers that talk about a particular pad.

use std::io;
use std::path::{Path, PathBuf};

use super::report::Output;

pub const KEYCHRON: u16 = 0x3434;
pub const KEY_BYTES: usize = 0x300 / 8;
pub const ABS_BYTES: usize = 0x40 / 8;
pub const EV_BYTES: usize = 0x20 / 8;
pub const BUS_USB: u16 = 0x03;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    DualSense,
    DualSenseEdge,
    DualShock4,
    SteamController2015,
    SteamController2026,
    Ultimate2,
    Xbox,
    Other,
}

impl Kind {
    pub fn has_hid_rumble(self) -> bool {
        matches!(self, Kind::Ultimate2)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub event: PathBuf,
    pub name: String,
    pub kind: Kind,
    pub bus: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
    pub driver: String,
    pub hidraw: Option<PathBuf>,
    pub touchpad: Option<PathBuf>,
    pub rumble: bool,
    pub keyboard_joystick: bool,
}

impl Found {
    pub fn steam_client(&self) -> Option<&Path> {
        self.hidraw
            .as_deref()
            .filter(|_| self.kind == Kind::SteamController2026 && self.driver == "hid-steam")
    }

    pub fn idle_joystick(&self) -> bool {
        self.keyboard_joystick && self.vendor != KEYCHRON
    }

    pub fn is_usb(&self) -> bool {
        self.bus == BUS_USB
    }

    pub fn same_device(&self, other: &Found) -> bool {
        (&self.event, &self.name, self.bus, self.vendor, self.product, self.version)
            == (&other.event, &other.name, other.bus, other.vendor, other.product, other.version)
    }

    pub fn has_hid_rumble(&self) -> bool {
        self.kind.has_hid_rumble() && self.hidraw.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamClient {
    pub node: PathBuf,
    pub bus: u16,
    pub vendor: u16,
    pub product: u16,
}

impl SteamClient {
    /// Opens the client's input node; no raw Steam HID node is opened on Windows here.
    pub fn open_verified(&self) -> io::Result<std::fs::File> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "Steam controller nodes are not available on Windows"))
    }
}

pub fn steam_clients(_dev: &Path, _sys: &Path) -> Vec<SteamClient> {
    Vec::new()
}

/// Steam controllers with grip haptics (Linux hidraw discovery); none on Windows here.
pub fn steam_grip_clients(_dev: &Path, _sys: &Path) -> Vec<SteamClient> {
    Vec::new()
}

/// No evdev devices on Windows: XInput pads are polled through [`super::Controllers`].
pub fn scan(_dev: &Path, _sys: &Path) -> Vec<Found> {
    Vec::new()
}

pub fn access_problem(_found: &Found) -> Option<String> {
    None
}

#[allow(dead_code)]
pub(crate) fn stop_active_hid_rumble() {}

#[allow(dead_code)]
pub(crate) fn free_held_triggers() {}

pub struct Pad {
    found: Found,
    keys: [u8; KEY_BYTES],
    abs: [AbsInfo; 0x40],
}

impl Pad {
    pub fn open(found: Found) -> io::Result<Pad> {
        Self::open_input(found)
    }

    pub fn open_input(found: Found) -> io::Result<Pad> {
        Ok(Pad {
            found,
            keys: [0u8; KEY_BYTES],
            abs: [AbsInfo::default(); 0x40],
        })
    }

    pub fn found(&self) -> &Found {
        &self.found
    }

    pub fn can_rumble(&self) -> bool {
        self.found.rumble
    }

    pub fn event_bits(&self) -> io::Result<[u8; EV_BYTES]> {
        Ok([0u8; EV_BYTES])
    }

    pub fn key_bits(&self) -> io::Result<[u8; KEY_BYTES]> {
        Ok(self.keys)
    }

    pub fn abs_bits(&self) -> io::Result<[u8; ABS_BYTES]> {
        Ok([0u8; ABS_BYTES])
    }

    pub fn has_touchpad(&self) -> bool {
        self.found.touchpad.is_some()
    }

    pub fn touchpad_state(&mut self) -> Option<bool> {
        None
    }

    pub fn refresh(&mut self) -> io::Result<()> {
        Ok(())
    }

    pub fn taken(&self) -> bool {
        false
    }

    pub fn keys(&self) -> &[u8; KEY_BYTES] {
        &self.keys
    }

    pub fn abs(&self, code: u16) -> Option<AbsInfo> {
        self.abs.get(code as usize).copied()
    }

    pub fn has_outputs(&self) -> bool {
        false
    }

    pub fn set_outputs(&mut self, _out: &Output) -> io::Result<bool> {
        Ok(false)
    }

    pub fn rumble(&mut self, _strong: u16, _weak: u16) -> io::Result<()> {
        Ok(())
    }
}


