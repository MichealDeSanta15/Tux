use anyhow::{Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub use pengvin_core::paths::{data_home as data, home, state_home as state};
pub use pengvin_link::key;
pub fn root() -> PathBuf {
    data().join("experiments-v1")
}
pub fn cache() -> PathBuf {
    pengvin_core::paths::cache_home().join("experiments-v1")
}
pub fn folder(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).with_context(|| path.display().to_string())
}

/// Allocated bytes of a file (`st_blocks * 512` on Unix; the file size rounded to a page on
/// Windows, which does not report an allocation size).
pub fn allocated(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        meta.len().div_ceil(4096) * 4096
    }
}

/// Number of hard links to the file (1 on Windows, which does not report it in the safe API).
pub fn link_count(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        1
    }
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn lock(path: &Path) -> Result<Option<fs::File>> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .mode(0o600)
            .write(true)
            .open(path)?;
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result == 0 {
            return Ok(Some(file));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(error.into())
        }
    }
    // On Windows opening the file with no sharing is the lock: a second open fails while the
    // first holds it.
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match fs::OpenOptions::new().create(true).truncate(false).write(true).share_mode(0).open(path) {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.raw_os_error() == Some(32) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

pub fn experiment(text: &str) -> Result<crate::model::Experiment> {
    Ok(serde_json::from_str(text)?)
}

pub fn record(bytes: &[u8]) -> Result<crate::model::Record> {
    let raw = zstd::bulk::decompress(bytes, crate::wire::RECORD_LIMIT)?;
    Ok(serde_json::from_slice(&raw)?)
}
