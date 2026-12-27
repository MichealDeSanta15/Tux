//! Gamepad input on Windows through XInput (loaded at run time so the runtime does not depend
//! on a particular xinput DLL being present). Pads are presented through the same normalized
//! [`ControllerState`] the Linux evdev implementation produces.


use super::{
    A, B, ControllerState, DOWN, LEFT, LEFT_SHOULDER, LEFT_STICK, MENU, RIGHT, RIGHT_SHOULDER,
    RIGHT_STICK, UP, VIEW, X, Y,
};

const SLOTS: usize = 4;
const ID_BASE: u64 = 0x5849_4e50_0000_0000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct XInputGamepad {
    buttons: u16,
    left_trigger: u8,
    right_trigger: u8,
    thumb_lx: i16,
    thumb_ly: i16,
    thumb_rx: i16,
    thumb_ry: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct XInputState {
    packet: u32,
    gamepad: XInputGamepad,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct XInputVibration {
    left: u16,
    right: u16,
}

type GetState = unsafe extern "system" fn(u32, *mut XInputState) -> u32;
type SetState = unsafe extern "system" fn(u32, *const XInputVibration) -> u32;

struct XInput {
    get_state: GetState,
    set_state: SetState,
}

fn xinput() -> Option<&'static XInput> {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    static API: OnceLock<Option<XInput>> = OnceLock::new();
    API.get_or_init(|| {
        for dll in ["xinput1_4.dll", "xinput1_3.dll", "xinput1_2.dll", "xinput9_1_0.dll"] {
            let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: NUL-terminated wide string.
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if module.is_null() {
                continue;
            }
            // SAFETY: plain symbol lookups in a loaded module.
            let get = unsafe { GetProcAddress(module, c"XInputGetState".as_ptr().cast()) };
            let set = unsafe { GetProcAddress(module, c"XInputSetState".as_ptr().cast()) };
            if let (Some(get), Some(set)) = (get, set) {
                // SAFETY: the XInput exports have these signatures.
                return Some(XInput {
                    get_state: unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, GetState>(get) },
                    set_state: unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SetState>(set) },
                });
            }
        }
        None
    })
    .as_ref()
}

fn stick(value: i16) -> f32 {
    (f32::from(value) / 32767.0).clamp(-1.0, 1.0)
}

fn convert(pad: &XInputGamepad) -> ControllerState {
    let mut buttons = 0u32;
    let b = pad.buttons;
    if b & 0x0001 != 0 {
        buttons |= UP;
    }
    if b & 0x0002 != 0 {
        buttons |= DOWN;
    }
    if b & 0x0004 != 0 {
        buttons |= LEFT;
    }
    if b & 0x0008 != 0 {
        buttons |= RIGHT;
    }
    if b & 0x0010 != 0 {
        buttons |= MENU;
    }
    if b & 0x0020 != 0 {
        buttons |= VIEW;
    }
    if b & 0x0040 != 0 {
        buttons |= LEFT_STICK;
    }
    if b & 0x0080 != 0 {
        buttons |= RIGHT_STICK;
    }
    if b & 0x0100 != 0 {
        buttons |= LEFT_SHOULDER;
    }
    if b & 0x0200 != 0 {
        buttons |= RIGHT_SHOULDER;
    }
    if b & 0x1000 != 0 {
        buttons |= A;
    }
    if b & 0x2000 != 0 {
        buttons |= B;
    }
    if b & 0x4000 != 0 {
        buttons |= X;
    }
    if b & 0x8000 != 0 {
        buttons |= Y;
    }
    ControllerState {
        buttons,
        left_trigger: f32::from(pad.left_trigger) / 255.0,
        right_trigger: f32::from(pad.right_trigger) / 255.0,
        left_x: stick(pad.thumb_lx),
        left_y: stick(pad.thumb_ly),
        right_x: stick(pad.thumb_rx),
        right_y: stick(pad.thumb_ry),
        extras: 0,
    }
}

pub struct Controllers {
    present: [bool; SLOTS],
}

impl Default for Controllers {
    fn default() -> Self {
        Self {
            present: [false; SLOTS],
        }
    }
}

impl Controllers {
    fn poll(&mut self) -> Vec<(u64, ControllerState)> {
        let mut out = Vec::new();
        let Some(api) = xinput() else {
            return out;
        };
        for slot in 0..SLOTS {
            let mut state = XInputState::default();
            // SAFETY: valid out-pointer; returns 0 for a connected pad.
            let result = unsafe { (api.get_state)(slot as u32, &mut state) };
            if result == 0 {
                self.present[slot] = true;
                out.push((ID_BASE | slot as u64, convert(&state.gamepad)));
            } else {
                self.present[slot] = false;
            }
        }
        out
    }

    pub fn connected(&mut self, _focused: bool) -> Vec<(u64, ControllerState)> {
        self.poll()
    }

    pub fn in_use(&mut self, _focused: bool) -> Vec<(u64, ControllerState)> {
        self.poll()
    }

    pub fn is_readable(&self, id: u64) -> bool {
        id & !0xff == ID_BASE && ((id & 0xff) as usize) < SLOTS
    }

    pub fn steam_grips(&self, _seats: &[Option<u64>], _strength: f32) -> Option<u64> {
        None
    }

    pub fn create_pressed<const N: usize>(&self, _seats: &[Option<u64>; N]) -> [bool; N] {
        [false; N]
    }

    pub fn is_sony(&self, _id: u64) -> bool {
        false
    }

    pub fn is_nintendo(&self, _id: u64) -> bool {
        false
    }

    pub fn is_steam(&self, _id: u64) -> bool {
        false
    }

    pub fn has_switch_labels(&self, _id: u64) -> bool {
        false
    }

    pub fn by_label(&self, _id: u64, state: ControllerState) -> ControllerState {
        state
    }

    pub fn rumble(&mut self, id: u64, low: u16, high: u16) {
        if !self.is_readable(id) {
            return;
        }
        let Some(api) = xinput() else { return };
        let slot = (id & 0xff) as u32;
        let vibration = XInputVibration { left: low, right: high };
        // SAFETY: valid slot and pointer; failure is ignored (pad may have disconnected).
        unsafe { (api.set_state)(slot, &vibration) };
    }
}

