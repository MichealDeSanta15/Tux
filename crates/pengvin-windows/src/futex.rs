//! Wait/wake on 32-bit words, over Win32's `WaitOnAddress` family.
//!
//! `WaitOnAddress` waits on one address and cannot mask waiters. A bitset wait therefore wakes
//! every waiter on the word and lets each check its own bit again (as `work_pool` does); a wait
//! on several words polls: it waits on the first word in short slices and re-checks the rest.

use std::sync::atomic::{AtomicU32, Ordering};

use windows_sys::Win32::Foundation::{ERROR_TIMEOUT, GetLastError};
use windows_sys::Win32::System::Threading::{WaitOnAddress, WakeByAddressAll, WakeByAddressSingle};

use crate::clock::{self, Deadline};

pub(crate) const MAX_WORDS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woke {
    /// A wake came.
    Woken,
    /// The word no longer held what was expected.
    Again,
    TimedOut,
    /// A signal ended the wait (never on Windows: waits are not interrupted by signals).
    Interrupted,
}

fn wait_on(address: *const AtomicU32, expected: u32, timeout_ms: u32) -> Woke {
    // SAFETY: `address` points at a live aligned u32; `expected` is a local copy WaitOnAddress
    // only reads for its size; the timeout is in milliseconds (u32::MAX = infinite).
    let ok = unsafe {
        WaitOnAddress(
            address.cast(),
            (&raw const expected).cast(),
            size_of::<u32>(),
            timeout_ms,
        )
    };
    if ok != 0 {
        Woke::Woken
    } else {
        // SAFETY: no arguments.
        let error = unsafe { GetLastError() };
        if error == ERROR_TIMEOUT { Woke::TimedOut } else { Woke::Again }
    }
}

/// Sleeps while `word` holds `expected`, until a [`wake`] or `deadline`.
pub fn wait(word: &AtomicU32, expected: u32, deadline: Deadline) -> Woke {
    if word.load(Ordering::Acquire) != expected {
        return Woke::Again;
    }
    let timeout = clock::timeout_ms(deadline);
    if timeout == 0 {
        return Woke::TimedOut;
    }
    wait_on(word, expected, timeout)
}

/// As [`wait`], waking only for a wake whose mask meets `mask`. `WaitOnAddress` cannot select
/// waiters, so every waiter on the word wakes and re-checks; the caller loops.
pub(crate) fn wait_bitset(word: &AtomicU32, expected: u32, deadline: Deadline, _mask: u32) -> Woke {
    wait(word, expected, deadline)
}

/// Waits until any of `count` words differs from its expected value, or `deadline` passes.
///
/// `WaitOnAddress` waits on one address, so this sleeps on the first word in short slices and
/// checks the others each time it wakes.
pub(crate) fn wait_any<'a>(
    count: usize,
    word: impl Fn(usize) -> (&'a AtomicU32, u32),
    deadline: Option<Deadline>,
) -> Woke {
    let count = count.min(MAX_WORDS);
    if count == 0 {
        return Woke::Again;
    }
    const SLICE_MS: u32 = 1;
    loop {
        let mut first: Option<(&AtomicU32, u32)> = None;
        for i in 0..count {
            let (at, seen) = word(i);
            if at.load(Ordering::Acquire) != seen {
                return Woke::Woken;
            }
            if i == 0 {
                first = Some((at, seen));
            }
        }
        let Some((at, seen)) = first else {
            return Woke::Again;
        };
        let timeout = match deadline {
            None => SLICE_MS,
            Some(d) => {
                let full = clock::timeout_ms(d);
                if full == 0 {
                    return Woke::TimedOut;
                }
                full.min(SLICE_MS)
            }
        };
        let woke = wait_on(at, seen, timeout);
        if woke == Woke::Again {
            return Woke::Woken;
        }
        if woke == Woke::TimedOut
            && let Some(d) = deadline
            && clock::timeout_ms(d) == 0
        {
            return Woke::TimedOut;
        }
    }
}

/// Wakes at most `n` waiters on `word`; how many it woke (an approximation: Win32 reports none).
pub fn wake(word: &AtomicU32, n: u32) -> u32 {
    wake_at(word.as_ptr(), n)
}

pub(crate) fn wake_at(at: *const u32, n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    // SAFETY: the address is the caller's; `WakeByAddress*` only reads the address.
    unsafe {
        if n == 1 {
            WakeByAddressSingle(at.cast());
        } else {
            WakeByAddressAll(at.cast());
        }
    }
    n
}

pub(crate) fn wake_bitset_at(at: *const u32, n: u32, _mask: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    // SAFETY: as `wake_at`; every waiter on the word wakes and re-checks its mask.
    unsafe { WakeByAddressAll(at.cast()) };
    n
}

/// Several-word waits are emulated, so they always work here.
pub(crate) fn has_waitv() -> bool {
    true
}

/// Ensures the system timer runs at 1 ms while any short-slice wait may sleep.
#[allow(dead_code)]
pub(crate) fn raise_timer_resolution() {
    #[link(name = "winmm")]
    unsafe extern "system" {
        fn timeBeginPeriod(period: u32) -> u32;
    }
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: plain Win32 call; the period stays raised for the process lifetime.
        unsafe { timeBeginPeriod(1) };
    });
}

const _: () = assert!(size_of::<AtomicU32>() == 4);


