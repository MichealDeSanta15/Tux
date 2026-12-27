use std::sync::OnceLock;
use std::time::Duration;

use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

fn frequency() -> i64 {
    static FREQ: OnceLock<i64> = OnceLock::new();
    *FREQ.get_or_init(|| {
        let mut freq = 0i64;
        // SAFETY: valid out-pointer; cannot fail on any supported Windows.
        unsafe { QueryPerformanceFrequency(&mut freq) };
        freq.max(1)
    })
}

fn ticks() -> i64 {
    let mut count = 0i64;
    // SAFETY: valid out-pointer.
    unsafe { QueryPerformanceCounter(&mut count) };
    count
}

/// The performance counter as a duration since an unspecified origin.
pub fn monotonic() -> Duration {
    let count = ticks().max(0) as u128;
    let freq = frequency() as u128;
    Duration::new((count / freq) as u64, ((count % freq) * 1_000_000_000 / freq) as u32)
}

/// Windows has no separate raw monotonic clock; the performance counter is the stable one.
pub fn monotonic_raw() -> Duration {
    monotonic()
}

pub fn wall() -> Duration {
    let mut ft: windows_sys::Win32::Foundation::FILETIME = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer.
    unsafe { GetSystemTimePreciseAsFileTime(&mut ft) };
    let filetime = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    // FILETIME counts 100 ns intervals since 1601-01-01.
    const EPOCH_SECS: u64 = 11_644_473_600;
    let secs = filetime / 10_000_000;
    let sub = filetime % 10_000_000;
    Duration::new(secs.saturating_sub(EPOCH_SECS), (sub * 100) as u32)
}

/// When a wait or sleep ends: never, or at an absolute time on [`monotonic`] or [`wall`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deadline {
    Never,
    Monotonic(Duration),
    Realtime(Duration),
}

fn remaining(deadline: Deadline) -> Option<Duration> {
    match deadline {
        Deadline::Never => None,
        Deadline::Monotonic(at) => Some(at.saturating_sub(monotonic())),
        Deadline::Realtime(at) => Some(at.saturating_sub(wall())),
    }
}

/// Sleeps until `deadline`; [`Deadline::Never`] never returns.
pub fn sleep_until(deadline: Deadline) {
    loop {
        let Some(left) = remaining(deadline) else {
            std::thread::sleep(Duration::from_secs(3_600));
            continue;
        };
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left);
        if remaining(deadline).is_some_and(|left| left.is_zero()) {
            return;
        }
    }
}

pub fn sleep(span: Duration) {
    sleep_until(Deadline::Monotonic(monotonic().saturating_add(span)));
}

/// Nanoseconds until `deadline`, for Win32 waits; `u32::MAX` is infinite.
pub(crate) fn timeout_ms(deadline: Deadline) -> u32 {
    const INFINITE: u32 = u32::MAX;
    match remaining(deadline) {
        None => INFINITE,
        Some(left) if left.is_zero() => 0,
        Some(left) => {
            let ms = left.as_millis().min(u128::from(INFINITE - 1)) as u32;
            ms.max(1)
        }
    }
}
