//! The title's window, natively on Win32: the process's main window, its client size, focus and
//! pointer state. The Linux side emulates the title's user32 on Wayland/X11; here the real
//! window already exists and this module only observes it.

use std::ffi::c_void;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, EnumWindows, GW_OWNER, GetClientRect, GetCursorPos,
    GetForegroundWindow, GetSystemMetrics, GetWindow, GetWindowThreadProcessId, IsWindow, IsWindowVisible,
    RegisterClassExW, SM_CXSCREEN, SM_CYSCREEN, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};
use windows_sys::Win32::Graphics::Gdi::ScreenToClient;

#[derive(Clone, Copy, Debug)]
pub enum NativeWindow {
    Win32 { hwnd: *mut c_void },
}

impl NativeWindow {
    pub fn hwnd(self) -> *mut c_void {
        match self {
            NativeWindow::Win32 { hwnd } => hwnd,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub buttons: [bool; 3],
    pub side: [bool; 2],
    pub same_screen: bool,
}

static FULLSCREEN: AtomicBool = AtomicBool::new(false);
static PICTURE: std::sync::Mutex<Option<(u32, u32)>> = std::sync::Mutex::new(None);
static HIDDEN: AtomicBool = AtomicBool::new(false);
static LOCKED: AtomicBool = AtomicBool::new(false);

fn is_our_main_window(hwnd: HWND) -> bool {
    // SAFETY: plain window queries.
    unsafe {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != std::process::id() || IsWindowVisible(hwnd) == 0 {
            return false;
        }
        if !GetWindow(hwnd, GW_OWNER).is_null() {
            return false;
        }
        let mut rect: RECT = std::mem::zeroed();
        if GetClientRect(hwnd, &mut rect) == 0 {
            return false;
        }
        rect.right - rect.left > 0 && rect.bottom - rect.top > 0
    }
}

unsafe extern "system" fn find_main(hwnd: HWND, out: LPARAM) -> i32 {
    if is_our_main_window(hwnd) {
        // SAFETY: `out` is the pointer to a local HWND passed by `find_title_hwnd`.
        unsafe { *(out as *mut HWND) = hwnd };
        return 0;
    }
    1
}

fn find_title_hwnd() -> Option<HWND> {
    let mut found: HWND = std::ptr::null_mut();
    // SAFETY: `found` lives across the enumeration and the callback writes only to it.
    unsafe { EnumWindows(Some(find_main), (&raw mut found) as LPARAM) };
    if found.is_null() {
        // Fall back to the foreground window when it belongs to this process.
        // SAFETY: plain query.
        let foreground = unsafe { GetForegroundWindow() };
        if !foreground.is_null() && is_our_main_window(foreground) {
            return Some(foreground);
        }
        return None;
    }
    Some(found)
}

fn cached_title() -> Option<HWND> {
    static CACHE: AtomicIsize = AtomicIsize::new(0);
    let cached = CACHE.load(Ordering::Acquire) as HWND;
    if !cached.is_null() {
        // SAFETY: handle validity check; the window belongs to another lifetime only if destroyed.
        if unsafe { IsWindow(cached) } != 0 {
            return Some(cached);
        }
    }
    let found = find_title_hwnd()?;
    CACHE.store(found as isize, Ordering::Release);
    Some(found)
}

pub fn fullscreen() -> Option<bool> {
    Some(FULLSCREEN.load(Ordering::Acquire))
}

/// Windows has no Wayland.
pub fn connected_to_wayland() -> Option<bool> {
    Some(false)
}

pub fn connect_display() -> Result<(), String> {
    Ok(())
}

pub fn title_window() -> Option<NativeWindow> {
    cached_title().map(|hwnd| NativeWindow::Win32 { hwnd: hwnd as *mut c_void })
}

const PROBE_CLASS: &[u16] = &[
    'P' as u16, 'e' as u16, 'n' as u16, 'g' as u16, 'V' as u16, 'I' as u16, 'n' as u16, 'P' as u16, 'r' as u16,
    'o' as u16, 'b' as u16, 'e' as u16, 0,
];

pub fn with_probe_surface<R>(f: impl FnOnce(NativeWindow) -> R) -> Option<R> {
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    // SAFETY: standard Win32 window class registration.
    let registered = *REGISTERED.get_or_init(|| unsafe {
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(DefWindowProcW),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: GetModuleHandleW(std::ptr::null()),
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: PROBE_CLASS.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        RegisterClassExW(&class) != 0
    });
    if !registered {
        return None;
    }
    let title: Vec<u16> = "PengVIn probe".encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: registered class and static title; window stays hidden (no WS_VISIBLE).
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            PROBE_CLASS.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            64,
            64,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return None;
    }
    let out = f(NativeWindow::Win32 { hwnd: hwnd as *mut c_void });
    // SAFETY: the window was created above and is ours.
    unsafe { DestroyWindow(hwnd) };
    Some(out)
}

/// HDR luminance comes from DXGI output metadata on Windows; not queried yet.
pub fn display_luminances() -> Result<Vec<(crate::wayland::Luminance, String)>, String> {
    Err("display luminance is not queried on Windows yet".into())
}

pub fn screen_size() -> Option<(u32, u32)> {
    // SAFETY: plain metric queries.
    let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    (w > 0 && h > 0).then_some((w as u32, h as u32))
}

pub fn set_fullscreen(fullscreen: bool) {
    FULLSCREEN.store(fullscreen, Ordering::Release);
}

pub fn set_picture(width: u32, height: u32) {
    *PICTURE.lock().unwrap_or_else(|e| e.into_inner()) = Some((width, height));
}

pub fn client_size() -> Option<(u32, u32)> {
    let hwnd = cached_title()?;
    let mut rect: RECT = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer and window handle.
    if unsafe { GetClientRect(hwnd, &mut rect) } == 0 {
        return None;
    }
    let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
    (w > 0 && h > 0).then_some((w as u32, h as u32))
}

pub fn size_line() -> Option<String> {
    client_size().map(|(w, h)| {
        let picture = *PICTURE.lock().unwrap_or_else(|e| e.into_inner());
        match picture {
            Some((pw, ph)) => format!("{w}x{h} ({pw}x{ph})"),
            None => format!("{w}x{h}"),
        }
    })
}

pub fn focused() -> bool {
    let Some(hwnd) = cached_title() else { return false };
    // SAFETY: plain query.
    unsafe { GetForegroundWindow() == hwnd }
}

pub fn hidden() -> bool {
    let Some(hwnd) = cached_title() else { return true };
    // SAFETY: plain query.
    unsafe { IsWindowVisible(hwnd) == 0 || HIDDEN.load(Ordering::Acquire) }
}

pub fn title_shown() -> bool {
    cached_title().is_some_and(|hwnd| unsafe { IsWindowVisible(hwnd) != 0 }) && !HIDDEN.load(Ordering::Acquire)
}

pub fn keys_down() -> Vec<u8> {
    Vec::new()
}

pub fn key_letter(_vk: u8) -> Option<u8> {
    None
}

pub fn key_text(_vk: u8, _shift: bool) -> Option<char> {
    None
}

pub fn key_text_with(_vk: u8, _shift: bool, _ctrl: bool, _alt: bool) -> String {
    String::new()
}

pub fn key_down(vk: u8) -> bool {
    // SAFETY: plain key-state query.
    (unsafe { GetAsyncKeyState(i32::from(vk)) } as u16 & 0x8000) != 0
}

/// A layered window frame shown above the title; the emulated user32 layered windows of the
/// Linux side have no Windows counterpart yet.
pub fn visible_layer() -> Option<(std::sync::Arc<pengvin_core::hud::LayeredFrame>, i32, i32)> {
    None
}

pub fn pointer() -> Option<Pointer> {
    let hwnd = cached_title()?;
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: valid out-pointer.
    if unsafe { GetCursorPos(&mut pt) } == 0 {
        return None;
    }
    // SAFETY: valid window handle and point.
    unsafe { ScreenToClient(hwnd, &mut pt) };
    let mut rect: RECT = unsafe { std::mem::zeroed() };
    if unsafe { GetClientRect(hwnd, &mut rect) } == 0 {
        return None;
    }
    let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
    let down = |vk: u16| -> bool {
        // SAFETY: plain key-state query.
        (unsafe { GetKeyState(i32::from(vk)) } as u16 & 0x8000) != 0
    };
    let same = pt.x >= 0 && pt.y >= 0 && pt.x < w && pt.y < h;
    Some(Pointer {
        x: pt.x,
        y: pt.y,
        width: w,
        height: h,
        buttons: [down(VK_LBUTTON), down(VK_RBUTTON), down(VK_MBUTTON)],
        side: [false, false],
        same_screen: same,
    })
}

pub fn take_wheel() -> i32 {
    0
}

pub fn warp_pointer(x: i32, y: i32) -> Option<(i32, i32)> {
    Some((x, y))
}

pub fn hide_cursor(hidden: bool) {
    HIDDEN.store(hidden, Ordering::Release);
}

pub fn set_pointer_locked(locked: bool) {
    LOCKED.store(locked, Ordering::Release);
}

pub fn set_cursor_position_hint(_x: f64, _y: f64) -> bool {
    true
}

pub fn set_pointer_confined(_confined: bool) -> bool {
    true
}

pub fn take_pointer_delta() -> Option<(i32, i32)> {
    None
}

pub(crate) fn pending_pointer_delta() -> Option<[f64; 2]> {
    None
}

pub fn queries_block() -> bool {
    false
}

pub(crate) fn inject_pointer_motion(_dx: f64, _dy: f64) {}

#[allow(dead_code)]
fn _unused() {
    let _ = LOCKED.load(Ordering::Relaxed);
}

