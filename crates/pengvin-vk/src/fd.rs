//! File-descriptor types: the platform's own on Unix; on Windows, indices into the runtime's
//! handle table, so the fd-shaped APIs of the arena keep one shape on both systems.

#[cfg(unix)]
pub use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};

#[cfg(windows)]
mod imp {
    pub type RawFd = i32;

    pub trait AsRawFd {
        fn as_raw_fd(&self) -> RawFd;
    }
    pub trait IntoRawFd {
        fn into_raw_fd(self) -> RawFd;
    }
    pub trait FromRawFd {
        /// # Safety
        /// `fd` must be a descriptor of the runtime's handle table, or negative for none.
        unsafe fn from_raw_fd(fd: RawFd) -> Self;
    }

    #[derive(Debug)]
    pub struct OwnedFd {
        fd: RawFd,
    }

    impl AsRawFd for OwnedFd {
        fn as_raw_fd(&self) -> RawFd {
            self.fd
        }
    }

    impl IntoRawFd for OwnedFd {
        fn into_raw_fd(self) -> RawFd {
            let fd = self.fd;
            std::mem::forget(self);
            fd
        }
    }

    impl FromRawFd for OwnedFd {
        unsafe fn from_raw_fd(fd: RawFd) -> Self {
            Self { fd }
        }
    }

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.fd >= 0 {
                pengvin_linux::sys::desc::close(self.fd);
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
