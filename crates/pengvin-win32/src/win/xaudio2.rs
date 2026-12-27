//! XAudio2 factory hook on Windows: the HLE audio module registers its engine factory here and
//! `xaudio2_9.dll!XAudio2Create` resolves to it, so the title's XAudio2 calls go to the HLE
//! engine (which mixes into PengVIn's audio sink) instead of the system DLL.

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

static CREATE: AtomicUsize = AtomicUsize::new(0);

/// Registers the HLE XAudio2 engine factory.
///
/// # Safety
/// `create` must match `XAudio2Create`'s signature and stay callable for the process lifetime.
pub unsafe fn register_create(create: unsafe extern "win64" fn(*mut *mut c_void, u32, u32) -> i32) {
    CREATE.store(create as usize, Ordering::Release);
}

/// HLE exports for the XAudio2 DLLs, when an engine factory was registered.
pub fn resolve(dll: &str, name: &str) -> Option<usize> {
    let dll = dll.to_ascii_lowercase();
    if !matches!(dll.as_str(), "xaudio2_9.dll" | "xaudio2_8.dll" | "xaudio2_7.dll" | "xaudio2_9redist.dll") {
        return None;
    }
    match name {
        // `XAudio2_9.dll` exports `XAudio2Create` at ordinal 1; imports by ordinal name it `#1`.
        "XAudio2Create" | "#1" => {
            let hook = CREATE.load(Ordering::Acquire);
            (hook != 0).then_some(hook)
        }
        _ => None,
    }
}
