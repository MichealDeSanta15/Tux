//! Wayland types kept for API parity. Windows presents through its own windowing system, so
//! there is no Wayland display and every query answers "not available".

use std::time::Duration;

use crate::window::NativeWindow;

/// The luminances of an output's image description, in nits.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Luminance {
    pub min: Option<f32>,
    pub max: Option<f32>,
    pub reference: Option<f32>,
    pub target_min: Option<f32>,
    pub target_max: Option<f32>,
    pub max_cll: Option<f32>,
    pub max_fall: Option<f32>,
    pub transfer: Option<u32>,
}

/// A frame-callback question on a Wayland surface; Windows has none.
pub struct Question;

impl Question {
    pub fn of(_window: NativeWindow) -> Option<Self> {
        None
    }

    pub fn answered(&mut self, _wait: Duration) -> bool {
        false
    }
}

pub struct Display;

impl Display {
    pub fn open() -> Result<Self, String> {
        Err("Wayland is not available on Windows".into())
    }

    pub fn raw_display(&self) -> *mut std::ffi::c_void {
        std::ptr::null_mut()
    }

    pub fn with_bare_surface<R>(&self, _f: impl FnOnce(*mut std::ffi::c_void) -> R) -> Result<R, String> {
        Err("Wayland is not available on Windows".into())
    }
}
