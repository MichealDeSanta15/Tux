//! Mouse input on Windows. Native pointer capture through raw input is not wired yet, so the
//! exported surface behaves as "keyboard and pad only": keys still drive the pad through
//! `pc_keyboard`, and pointer motion contributes nothing.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use super::{DRIVING, KeyState, NativeMouse, PadState, pc_keyboard, wheel_slot_stick};

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

pub(in crate::modules::gameinput) fn next_snapshot_seq() -> u64 {
    SNAPSHOT_SEQ.fetch_add(1, Relaxed)
}

pub(in crate::modules::gameinput) fn read(keys: &[KeyState]) -> PadState {
    pc_keyboard(keys, DRIVING.load(Relaxed))
}

pub(in crate::modules::gameinput) fn read_with(
    keys: &[KeyState],
    _focused_hint: Option<(u64, bool)>,
    _keys_hint: Option<(u64, &[u8])>,
) -> PadState {
    pc_keyboard(keys, DRIVING.load(Relaxed))
}

pub(in crate::modules::gameinput) fn read_native() -> NativeMouse {
    NativeMouse::default()
}

pub(in crate::modules::gameinput) fn read_native_with(
    _focused_hint: Option<(u64, bool)>,
    _keys_hint: Option<(u64, &[u8])>,
) -> NativeMouse {
    NativeMouse::default()
}

pub(in crate::modules::gameinput) fn sample_for_frame(base: PadState) -> PadState {
    base
}

pub(in crate::modules::gameinput) fn wheel_pointer_stick(_entering: bool) -> (f32, f32) {
    wheel_slot_stick((0.0, 0.0))
}

pub(in crate::modules::gameinput) fn release_preview(_stand_in: &mut PadState) {}

pub(in crate::modules::gameinput) fn minigame_stick() -> (f32, f32) {
    (0.0, 0.0)
}
