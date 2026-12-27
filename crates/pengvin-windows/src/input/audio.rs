//! Controller audio (a DualSense's speaker through the host's audio server). The Linux side
//! loads libpulse; on Windows there is no controller audio backend yet, so `load` reports the
//! backend as unavailable and callers fall back to silence.

use std::io;
use std::path::Path;

use super::pad::Found;

pub fn usb_card(_sys: &Path, _pad: &Found) -> Option<u32> {
    None
}

pub struct Backend;

impl Backend {
    pub fn load() -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "controller audio is not available on Windows"))
    }
}

pub struct Player<'a> {
    _api: &'a Backend,
}

impl<'a> Player<'a> {
    pub fn open(_api: &'a Backend, _card: u32, _rate: u32) -> io::Result<Option<Self>> {
        Ok(None)
    }

    pub fn play(
        &mut self,
        _buffer: &mut [[f32; 4]],
        _fill: impl FnMut(&mut [[f32; 4]]),
    ) -> io::Result<usize> {
        Ok(0)
    }
}
