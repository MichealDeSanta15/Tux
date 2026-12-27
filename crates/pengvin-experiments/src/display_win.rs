//! Experimental sandboxes need an isolated Wayland display on Linux; Windows has no Wayland
//! session to relay, so opening one always fails with the same message a Linux session without
//! Wayland gets.

use std::path::PathBuf;

pub struct Display {
    pub relay_socket: PathBuf,
}

impl Display {
    pub fn open() -> anyhow::Result<Self> {
        anyhow::bail!("Experiments need a Wayland session.")
    }
}
