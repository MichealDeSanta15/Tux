//! Vulkan entry-point forwarding for DLLs loaded by the title (DLSS, FidelityFX, frame
//! generation). On Windows the native Vulkan loader already uses the platform calling
//! convention, so the wrappers forward straight through.

use std::ffi::{c_char, c_void, CStr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub type PfnSysvVoid = unsafe extern "C" fn();
pub type PfnWin64Void = unsafe extern "win64" fn();

/// `VkAllocationCallbacks*` as the title passes it to the driver's create/destroy entry points.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Allocator(*const c_void);
pub type PfnNativeGipa = unsafe extern "C" fn(usize, *const c_char) -> Option<PfnSysvVoid>;
pub type PfnNativeGdpa = unsafe extern "C" fn(usize, *const c_char) -> Option<PfnSysvVoid>;

pub struct SwapchainHooks {
    pub wait_device: fn(usize) -> Option<i32>,
    pub wait_idle: fn(usize) -> Option<i32>,
    pub create: unsafe fn(usize, *const c_void, *mut u64) -> Option<i32>,
    pub destroy: fn(usize, u64),
    pub present: unsafe fn(usize, *const c_void) -> Option<i32>,
}

pub static SWAPCHAIN_HOOKS: OnceLock<SwapchainHooks> = OnceLock::new();

pub struct MemoryHooks {
    pub allocated: fn(usize, u64, u64),
    pub freeing: fn(usize, u64),
}

pub static MEMORY_HOOKS: OnceLock<MemoryHooks> = OnceLock::new();

/// The device zeroes memory on request (`VK_EXT_zero_initialize_device_memory`).
pub static ZEROES_MEMORY: AtomicBool = AtomicBool::new(false);

static DEVICE_GDPA: AtomicUsize = AtomicUsize::new(0);
static DLL_PRESENT_HOOK: AtomicUsize = AtomicUsize::new(0);
static PRESENTS: AtomicU64 = AtomicU64::new(0);
static ACTIVE_LUID: AtomicU64 = AtomicU64::new(0);

pub fn set_dll_present_hook(hook: Option<fn()>) {
    let ptr = hook.map_or(0, |f| f as usize);
    DLL_PRESENT_HOOK.store(ptr, Ordering::Release);
}

pub fn native_loaded() -> bool {
    loader_proc() != 0
}

fn loader_proc() -> usize {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
    static LOADER: OnceLock<usize> = OnceLock::new();
    *LOADER.get_or_init(|| {
        let name: Vec<u16> = "vulkan-1.dll".encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated wide module name.
        let mut module = unsafe { GetModuleHandleW(name.as_ptr()) };
        if module.is_null() {
            module = unsafe { LoadLibraryW(name.as_ptr()) };
        }
        if module.is_null() {
            return 0;
        }
        // SAFETY: export lookup in a loaded module.
        match unsafe { GetProcAddress(module, c"vkGetInstanceProcAddr".as_ptr().cast()) } {
            Some(proc) => proc as usize,
            None => 0,
        }
    })
}

fn loader_instance_proc() -> Option<unsafe extern "system" fn(usize, *const c_char) -> Option<PfnWin64Void>> {
    let proc = loader_proc();
    if proc == 0 {
        return None;
    }
    // SAFETY: the loader's vkGetInstanceProcAddr has this signature.
    Some(unsafe { std::mem::transmute::<usize, unsafe extern "system" fn(usize, *const c_char) -> Option<PfnWin64Void>>(proc) })
}

pub fn device_proc_addr(native_gdpa: PfnNativeGdpa) -> usize {
    DEVICE_GDPA.store(native_gdpa as usize, Ordering::Release);
    vkGetDeviceProcAddr_win64 as *const () as usize
}

pub fn instance_proc_addr() -> usize {
    vkGetInstanceProcAddr_win64 as *const () as usize
}

fn as_win64(func: PfnSysvVoid) -> Option<PfnWin64Void> {
    // SAFETY: on Windows `extern "C"` and `extern "win64"` are the same calling convention.
    Some(unsafe { std::mem::transmute::<*const (), PfnWin64Void>(func as *const ()) })
}

/// # Safety
/// `pName` must be null or a NUL-terminated ASCII Vulkan command name.
pub unsafe extern "win64" fn vkGetDeviceProcAddr_win64(
    device: usize,
    pName: *const c_char,
) -> Option<PfnWin64Void> {
    if pName.is_null() {
        return None;
    }
    // SAFETY: caller passes a NUL-terminated C string.
    let name = unsafe { CStr::from_ptr(pName) }.to_str().ok()?;
    if name == "vkGetDeviceProcAddr" {
        return Some(unsafe { std::mem::transmute::<*const (), PfnWin64Void>(vkGetDeviceProcAddr_win64 as *const ()) });
    }
    if name == "vkGetInstanceProcAddr" {
        return Some(unsafe { std::mem::transmute::<*const (), PfnWin64Void>(vkGetInstanceProcAddr_win64 as *const ()) });
    }
    let raw = DEVICE_GDPA.load(Ordering::Acquire);
    let native = if raw != 0 {
        // SAFETY: `DEVICE_GDPA` stores a valid `PfnNativeGdpa`.
        let gdpa: PfnNativeGdpa = unsafe { std::mem::transmute(raw) };
        // SAFETY: forwarded to the driver.
        unsafe { gdpa(device, pName) }
    } else {
        // Fall back to the native loader: `vkGetInstanceProcAddr(NULL)` answers global commands,
        // and the loader's device dispatch table answers the rest.
        let mut found = None;
        if let Some(gipa) = loader_instance_proc() {
            let gp = unsafe { gipa(device, pName) }.map(|p| unsafe { std::mem::transmute::<PfnWin64Void, PfnSysvVoid>(p) });
            found = gp;
        }
        found
    };
    native.and_then(as_win64)
}

/// # Safety
/// `pName` must be null or a NUL-terminated ASCII Vulkan command name.
pub unsafe extern "win64" fn vkGetInstanceProcAddr_win64(
    instance: usize,
    pName: *const c_char,
) -> Option<PfnWin64Void> {
    if pName.is_null() {
        return None;
    }
    // SAFETY: caller passes a NUL-terminated C string.
    let name = unsafe { CStr::from_ptr(pName) }.to_str().ok()?;
    if name == "vkGetInstanceProcAddr" {
        return Some(unsafe { std::mem::transmute::<*const (), PfnWin64Void>(vkGetInstanceProcAddr_win64 as *const ()) });
    }
    if name == "vkGetDeviceProcAddr" {
        return Some(unsafe { std::mem::transmute::<*const (), PfnWin64Void>(vkGetDeviceProcAddr_win64 as *const ()) });
    }
    let gipa = loader_instance_proc()?;
    // SAFETY: forwarded to the native Vulkan loader.
    unsafe { gipa(instance, pName) }
}

pub fn dll_presents() -> u64 {
    PRESENTS.load(Ordering::Relaxed)
}

#[allow(dead_code)]
pub fn active_luid() -> u64 {
    ACTIVE_LUID.load(Ordering::Acquire)
}

/// Hints the driver that INT8 is preferred for the given physical device; no device extension
/// filtering is needed through the native loader.
pub fn prefer_int8(_physical_device: usize) -> impl Drop {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {}
    }
    Restore
}

pub fn resolve(name: &str) -> Option<usize> {
    if name == "vkGetInstanceProcAddr" {
        return Some(instance_proc_addr());
    }
    if name == "vkGetDeviceProcAddr" {
        return Some(vkGetDeviceProcAddr_win64 as *const () as usize);
    }
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
    let wide: Vec<u16> = "vulkan-1.dll".encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: plain module and export lookups.
    let module = unsafe {
        let mut m = GetModuleHandleW(wide.as_ptr());
        if m.is_null() {
            m = LoadLibraryW(wide.as_ptr());
        }
        m
    };
    if module.is_null() {
        return None;
    }
    let cname = std::ffi::CString::new(name).ok()?;
    // SAFETY: NUL-terminated export name.
    unsafe { GetProcAddress(module, cname.as_ptr().cast()) }.map(|p| p as usize)
}

pub fn resolve_dll(dll: &str, name: &str) -> Option<usize> {
    if dll.eq_ignore_ascii_case("vulkan-1.dll") {
        resolve(name)
    } else {
        None
    }
}

