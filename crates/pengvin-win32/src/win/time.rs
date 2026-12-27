//! Performance counter and tick helpers. The counter is exposed at a fixed 10 MHz rate
//! (`QPC_FREQUENCY`) regardless of the platform's own counter frequency.

pub type BOOL = i32;
pub const FALSE: BOOL = 0;
pub const TRUE: BOOL = 1;

pub const QPC_FREQUENCY: i64 = 10_000_000;

/// The performance counter in 10 MHz ticks.
pub unsafe extern "win64" fn QueryPerformanceCounter(lpPerformanceCount: *mut i64) -> BOOL {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Performance::{QueryPerformanceCounter as Qpc, QueryPerformanceFrequency};
    static FREQ: OnceLock<i64> = OnceLock::new();
    let freq = *FREQ.get_or_init(|| {
        let mut f = 0i64;
        // SAFETY: valid out-pointer.
        unsafe { QueryPerformanceFrequency(&mut f) };
        f.max(1)
    });
    if lpPerformanceCount.is_null() {
        return FALSE;
    }
    let mut raw = 0i64;
    // SAFETY: valid out-pointer.
    unsafe { Qpc(&mut raw) };
    let scaled = ((i128::from(raw) * i128::from(QPC_FREQUENCY)) / i128::from(freq)) as i64;
    // SAFETY: non-null out-pointer checked above.
    unsafe { *lpPerformanceCount = scaled };
    TRUE
}

pub unsafe extern "win64" fn QueryPerformanceFrequency(lpFrequency: *mut i64) -> BOOL {
    if lpFrequency.is_null() {
        return FALSE;
    }
    // SAFETY: non-null out-pointer checked above.
    unsafe { *lpFrequency = QPC_FREQUENCY };
    TRUE
}

pub extern "win64" fn GetTickCount64() -> u64 {
    // SAFETY: no arguments.
    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
}
