macro_rules! resolve_exports {
    ($name:ident; $($function:ident),+ $(,)?) => {
        resolve_exports! { $name; $($function),+; _ => return None, }
    };
    ($name:ident; $($function:ident),+; $($special:tt)+) => {
        Some(match $name {
            $(stringify!($function) => $function as *const () as usize,)+
            $($special)*
        })
    };
}

#[allow(unused_macros)]
macro_rules! stubs {
    ($(
        $(#[$meta:meta])*
        fn $name:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? $(= $body:expr)?;
    )+) => {$(
        $(#[$meta])*
        #[unsafe(link_section = concat!(".text.pengvin.", stringify!($name)))]
        pub(crate) unsafe extern "win64" fn $name($($arg: $ty),*) $(-> $ret)? {
            $($body)?
        }
    )+};
}

#[allow(unused_macros)]
macro_rules! text_pairs {
    ($vis:vis type Ansi = $byte:ty; $(
        $(#[$meta:meta])*
        fn $ansi:ident, $wide:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? $body:block
    )+) => {
        mod ansi_exports {
            use super::*;
            type T = $byte;
            $(
                $(#[$meta])*
                #[unsafe(link_section = concat!(".text.pengvin.", stringify!($ansi)))]
                $vis unsafe extern "win64" fn $ansi($($arg: $ty),*) $(-> $ret)? $body
            )+
        }
        mod wide_exports {
            use super::*;
            type T = u16;
            $(
                $(#[$meta])*
                #[unsafe(link_section = concat!(".text.pengvin.", stringify!($wide)))]
                $vis unsafe extern "win64" fn $wide($($arg: $ty),*) $(-> $ret)? $body
            )+
        }
        $vis use {ansi_exports::*, wide_exports::*};
    };
    ($($pairs:tt)+) => {
        text_pairs! { pub(crate) type Ansi = std::ffi::c_char; $($pairs)+ }
    };
}

#[allow(unused_macros)]
macro_rules! aligned_trampolines {
    ($($trampoline:ident => $function:ident($stack_args:literal)),+ $(,)?) => {
        $(
            std::arch::global_asm!(
                ".text",
                concat!(".globl ", stringify!($trampoline)),
                concat!(stringify!($trampoline), ":"),
                "push rbp",
                "mov rbp, rsp",
                "and rsp, -16",
                "sub rsp, {frame}",
                ".set .Larg, 32",
                ".rept {slots}",
                "mov rax, [rbp + 16 + .Larg]",
                "mov [rsp + .Larg], rax",
                ".set .Larg, .Larg + 8",
                ".endr",
                "call {function}",
                "mov rsp, rbp",
                "pop rbp",
                "ret",
                frame = const 32 + (($stack_args + 1) / 2) * 16,
                slots = const $stack_args,
                function = sym $function,
            );
        )+
        unsafe extern "C" {
            $(fn $trampoline();)+
        }

        fn aligned_export(name: &str) -> Option<usize> {
            Some(match name {
                $(stringify!($function) => $trampoline as *const () as usize,)+
                _ => return None,
            })
        }
    };
}

#[track_caller]
pub(crate) fn locked<T>(mutex: &pengvin_probe::Mutex<T>) -> pengvin_probe::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn reading<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn writing<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn fail<R>(code: u32, failed: R) -> R {
    thread::set_last_error(code);
    failed
}

pub(crate) fn guard<R>(failed: R, body: impl FnOnce() -> Result<R, u32>) -> R {
    body().unwrap_or_else(|code| fail(code, failed))
}

pub(crate) fn require(holds: bool, code: u32) -> Result<(), u32> {
    if holds { Ok(()) } else { Err(code) }
}

pub(crate) unsafe fn put<T>(out: *mut T, value: T) {
    if !out.is_null() {
        unsafe { out.write_unaligned(value) };
    }
}

#[cfg(unix)]
pub mod owner;
#[cfg(unix)]
pub use owner::{Slice, claims, owner};

#[cfg(unix)]
pub mod achievements;
#[cfg(unix)]
pub mod apc;
#[cfg(unix)]
pub mod avrt;
#[cfg(unix)]
pub mod com;
#[cfg(unix)]
pub mod file_hooks;
#[cfg(unix)]
pub mod file_overlay;
#[cfg(unix)]
pub mod keys;
#[cfg(unix)]
pub mod crt;
#[cfg(unix)]
pub mod d2d1;
#[cfg(unix)]
pub mod dwrite;
#[cfg(unix)]
pub mod fs;
#[cfg(unix)]
pub mod loader;
#[cfg(unix)]
pub mod look;
#[cfg(unix)]
pub mod media;
#[cfg(unix)]
pub mod nt;
#[cfg(unix)]
pub mod printf;
#[cfg(unix)]
pub mod psm;
#[cfg(unix)]
pub mod resource;
#[cfg(unix)]
pub mod settings;
#[cfg(unix)]
pub mod stdio;
#[cfg(unix)]
pub mod steam_focus;
#[cfg(unix)]
pub mod steam_input;
#[cfg(unix)]
pub mod steam_overlay;
#[cfg(unix)]
pub mod stubs;
#[cfg(unix)]
pub mod sync;
#[cfg(unix)]
pub mod thread;
#[cfg(unix)]
pub mod time;
#[cfg(unix)]
pub mod ucrt;
#[cfg(unix)]
pub mod vk_thunk;
#[cfg(unix)]
pub mod watch;
#[cfg(unix)]
pub mod wayland;
#[cfg(unix)]
pub mod wic;
#[cfg(unix)]
pub mod window;
#[cfg(unix)]
pub mod winerror;
#[cfg(unix)]
pub mod winmem;
#[cfg(unix)]
pub mod winsock;
#[cfg(unix)]
pub mod x11;
#[cfg(unix)]
pub mod xaudio2;
#[cfg(unix)]
pub mod xinput;
#[cfg(unix)]
mod keyboard_layout;
#[cfg(windows)]
pub mod achievements;
#[cfg(windows)]
pub mod com;
#[cfg(windows)]
pub mod file_hooks;
#[cfg(windows)]
pub mod file_overlay;
#[cfg(windows)]
#[path = "win/loader.rs"]
pub mod loader;
#[cfg(windows)]
#[path = "win/xaudio2.rs"]
pub mod xaudio2;
#[cfg(windows)]
pub mod xinput;
#[cfg(windows)]
#[path = "win/fs.rs"]
pub mod fs;
#[cfg(windows)]
#[path = "keys.rs"]
pub mod keys;
#[cfg(windows)]
#[path = "win/look.rs"]
pub mod look;
#[cfg(windows)]
#[path = "win/psm.rs"]
pub mod psm;
#[cfg(windows)]
#[path = "win/settings.rs"]
pub mod settings;
#[cfg(windows)]
#[path = "win/stubs.rs"]
pub mod stubs;
#[cfg(windows)]
#[path = "win/steam_overlay.rs"]
pub mod steam_overlay;
#[cfg(windows)]
#[path = "win/sync.rs"]
pub mod sync;
#[cfg(windows)]
#[path = "win/thread.rs"]
pub mod thread;
#[cfg(windows)]
#[path = "win/time.rs"]
pub mod time;
#[cfg(windows)]
#[path = "win/vk_thunk.rs"]
pub mod vk_thunk;
#[cfg(windows)]
#[path = "win/watch.rs"]
pub mod watch;
#[cfg(windows)]
#[path = "win/wayland.rs"]
pub mod wayland;
#[cfg(windows)]
#[path = "win/window.rs"]
pub mod window;
#[cfg(windows)]
#[path = "win/winerror.rs"]
pub mod winerror;
#[cfg(windows)]
#[path = "win/winmem.rs"]
pub mod winmem;
#[cfg(windows)]
#[path = "version.rs"]
pub mod version;
#[cfg(windows)]
#[path = "win/owner.rs"]
pub mod owner;
#[cfg(windows)]
pub use owner::{Slice, claims, owner};

/// A child holds every descriptor of this test process from its fork until it execs or exits, and
/// one without `O_CLOEXEC` past its exec too. Tests that start a process take [`forks::starting`];
/// tests that a child holding one of their descriptors breaks (a pipe's end of file, a released
/// lock) take [`forks::alone`], so no child exists while they run.
#[cfg(test)]
pub(crate) mod forks {
    use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

    static FORKS: RwLock<()> = RwLock::new(());

    pub(crate) fn starting() -> RwLockReadGuard<'static, ()> {
        FORKS.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn alone() -> RwLockWriteGuard<'static, ()> {
        FORKS.write().unwrap_or_else(|e| e.into_inner())
    }
}

