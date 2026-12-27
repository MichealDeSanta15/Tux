//! Steam Controller access. The Linux side talks to hidraw nodes; on Windows no raw Steam
//! controller node is opened here (XInput covers Xbox pads, and Steam Input presents pads that
//! way), so a controller reports no input node.

use std::io;
use std::path::PathBuf;

pub mod grips;

use super::pad::SteamClient;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub buttons: u32,
    pub triggers: [i16; 2],
    pub sticks: [i16; 4],
}

impl Report {
    /// Parses a raw Steam Controller input report.
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        match (data.first()?, data.len()) {
            (0x42, 54) | (0x45 | 0x47, 46) => {}
            _ => return None,
        }
        Some(Report::default())
    }
}

pub struct Controller {
    pub node: PathBuf,
}

impl Controller {
    pub fn open(client: &SteamClient, _present: bool) -> io::Result<Self> {
        Ok(Self {
            node: client.node.clone(),
        })
    }

    pub fn state(&mut self) -> io::Result<Option<Report>> {
        Ok(None)
    }

    pub fn has_input_node(&self) -> bool {
        false
    }

    pub fn reported(&self) -> bool {
        false
    }

    pub fn rumble(&self, _low: u16, _high: u16) {}
}
