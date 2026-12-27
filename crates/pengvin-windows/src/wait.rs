use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use crate::clock;
use crate::futex;

mod handoff;
pub use handoff::{
    changed, drives, enable_driver_handoffs, enable_worker_handoffs, on_driver_stall, set_handoff_windows, skip_handoff,
    watch, watch_driver_stalls, worker_window,
};
mod standing;
pub use standing::{pass_wakes_before_suspend, standing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    No,
    Yes,
    /// A mutex its owner ended without releasing: taken, and the owner's state may be half done.
    Abandoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Other,
    AutoEvent,
    ManualEvent,
    Semaphore,
    Mutex,
}

impl Kind {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::AutoEvent,
            2 => Self::ManualEvent,
            3 => Self::Semaphore,
            4 => Self::Mutex,
            _ => Self::Other,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Other => "object",
            Self::AutoEvent => "auto-reset event",
            Self::ManualEvent => "manual-reset event",
            Self::Semaphore => "semaphore",
            Self::Mutex => "mutex",
        }
    }
}

pub trait Waitable: Sync {
    fn word(&self) -> &AtomicU32;
    fn sleepers(&self) -> Option<&AtomicU32> {
        None
    }
    fn kind(&self) -> Kind {
        Kind::Other
    }
    /// Takes what a satisfied wait takes (an auto-reset event's signal, a semaphore unit, a
    /// mutex's ownership), or says it cannot now.
    fn take(&self) -> Taken;
    fn ready(&self) -> bool;
    fn holder(&self) -> u32 {
        0
    }
    /// Gives back what a [`Self::take`] that said `taken` took: a wait on all of several objects
    /// that could not take every one.
    fn untake(&self, taken: Taken) {
        let _ = taken;
    }
    fn by(&self) -> u32 {
        0
    }
}

#[derive(Debug, Default)]
struct Notification {
    seq: AtomicU32,
    sleepers: AtomicU32,
}

impl Notification {
    const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            sleepers: AtomicU32::new(0),
        }
    }

    fn publish(&self, n: u32) {
        self.seq.fetch_add(1, Ordering::SeqCst);
        if self.sleepers.load(Ordering::SeqCst) != 0 {
            futex::wake(&self.seq, n);
        }
    }
}

/// An event, set or not. A manual-reset one stays set until [`Event::reset`] and its set wakes
/// every waiter; an auto-reset one is reset by the one wait it ends, and its set wakes one.
#[derive(Debug)]
pub struct Event {
    set: AtomicU32,
    sleepers: AtomicU32,
    manual: bool,
    by: pengvin_probe::By,
}

impl Event {
    pub const fn new(manual: bool, set: bool) -> Self {
        Self {
            set: AtomicU32::new(set as u32),
            sleepers: AtomicU32::new(0),
            manual,
            by: pengvin_probe::By::new(),
        }
    }

    pub fn set(&self) {
        self.by.note();
        if self.set.fetch_or(1, Ordering::SeqCst) & 1 == 0
            && self.sleepers.load(Ordering::SeqCst) != 0
        {
            futex::wake(&self.set, if self.manual { u32::MAX } else { 1 });
        }
    }

    pub fn reset(&self) {
        let _ = self.set.try_update(Ordering::Release, Ordering::Relaxed, Self::consume);
    }

    pub fn is_set(&self) -> bool {
        self.set.load(Ordering::Acquire) & 1 != 0
    }

    fn consume(state: u32) -> Option<u32> {
        (state & 1 != 0).then(|| state.wrapping_add(1))
    }

    pub fn is_manual_reset(&self) -> bool {
        self.manual
    }

    pub fn wait(&self, timeout: Option<Duration>) -> bool {
        wait_any(&[self], timeout).is_some()
    }
}

impl Waitable for Event {
    fn sleepers(&self) -> Option<&AtomicU32> {
        Some(&self.sleepers)
    }

    fn word(&self) -> &AtomicU32 {
        &self.set
    }

    fn kind(&self) -> Kind {
        if self.manual {
            Kind::ManualEvent
        } else {
            Kind::AutoEvent
        }
    }

    fn take(&self) -> Taken {
        let took = if self.manual {
            self.is_set()
        } else {
            self.set
                .try_update(Ordering::AcqRel, Ordering::Acquire, Self::consume)
                .is_ok()
        };
        if took { Taken::Yes } else { Taken::No }
    }

    fn ready(&self) -> bool {
        self.is_set()
    }

    fn untake(&self, _: Taken) {
        if !self.manual {
            self.set();
        }
    }

    fn by(&self) -> u32 {
        self.by.get()
    }
}

/// A count of units, at most `max`. A release of `n` units wakes `n` waiters.
#[derive(Debug)]
pub struct Semaphore {
    changed: Notification,
    count: AtomicU32,
    max: u32,
    by: pengvin_probe::By,
}

impl Semaphore {
    pub const fn new(count: u32, max: u32) -> Self {
        Self {
            changed: Notification::new(),
            count: AtomicU32::new(count),
            max,
            by: pengvin_probe::By::new(),
        }
    }

    /// Adds `n` units and returns the count before, or `None` (and adds nothing) when that would
    /// pass the maximum.
    pub fn release(&self, n: u32) -> Option<u32> {
        let before = self
            .count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                c.checked_add(n).filter(|&after| after <= self.max)
            })
            .ok()?;
        if n > 0 {
            self.by.note();
            self.changed.publish(n);
        }
        Some(before)
    }

    pub fn count(&self) -> u32 {
        self.count.load(Ordering::Acquire)
    }

    pub fn acquire(&self, timeout: Option<Duration>) -> bool {
        wait_any(&[self], timeout).is_some()
    }
}

impl Waitable for Semaphore {
    fn sleepers(&self) -> Option<&AtomicU32> {
        Some(&self.changed.sleepers)
    }

    fn word(&self) -> &AtomicU32 {
        &self.changed.seq
    }

    fn kind(&self) -> Kind {
        Kind::Semaphore
    }

    fn take(&self) -> Taken {
        let took = self
            .count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| c.checked_sub(1))
            .is_ok();
        if took { Taken::Yes } else { Taken::No }
    }

    fn ready(&self) -> bool {
        self.count() != 0
    }

    /// Never past the maximum: a release between the take and the give-back may have filled it,
    /// where Windows, which takes at once, would have refused that release.
    fn untake(&self, _: Taken) {
        let max = self.max;
        let _ = self
            .count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c < max).then_some(c + 1)
            });
        self.changed.publish(1);
    }

    fn by(&self) -> u32 {
        self.by.get()
    }
}

pub fn thread_id() -> u32 {
    thread_local! {
        static TID: Cell<u32> = const { Cell::new(0) };
    }
    TID.with(|tid| {
        if tid.get() == 0 {
            tid.set(crate::thread::tid());
        }
        tid.get()
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOwner;

/// A mutex owned by one thread at a time, which may take it again (each take is released once).
#[derive(Debug)]
pub struct Mutex {
    changed: Notification,
    owner: AtomicU32,
    recursion: AtomicU32,
    abandoned: AtomicBool,
}

impl Mutex {
    pub fn new(owned: bool) -> Self {
        Self {
            changed: Notification::default(),
            owner: AtomicU32::new(if owned { thread_id() } else { 0 }),
            recursion: AtomicU32::new(owned as u32),
            abandoned: AtomicBool::new(false),
        }
    }

    pub fn owner(&self) -> u32 {
        self.owner.load(Ordering::Acquire)
    }

    /// Releases one take of the calling thread's; the last frees the mutex and wakes one waiter.
    /// True when it is free now.
    pub fn release(&self) -> Result<bool, NotOwner> {
        if self.owner() != thread_id() {
            return Err(NotOwner);
        }
        if self.recursion.fetch_sub(1, Ordering::AcqRel) > 1 {
            return Ok(false);
        }
        self.owner.store(0, Ordering::Release);
        self.changed.publish(1);
        Ok(true)
    }

    /// Frees the mutex if thread `tid` owns it, marked abandoned, and wakes one waiter: what a
    /// thread's end does to the mutexes it still owns. True when it did.
    pub fn abandon(&self, tid: u32) -> bool {
        if self.owner() != tid {
            return false;
        }
        self.recursion.store(0, Ordering::Release);
        self.abandoned.store(true, Ordering::Release);
        self.owner.store(0, Ordering::Release);
        self.changed.publish(1);
        true
    }
}

impl Waitable for Mutex {
    fn sleepers(&self) -> Option<&AtomicU32> {
        Some(&self.changed.sleepers)
    }

    fn word(&self) -> &AtomicU32 {
        &self.changed.seq
    }

    fn holder(&self) -> u32 {
        self.owner()
    }

    fn kind(&self) -> Kind {
        Kind::Mutex
    }

    fn take(&self) -> Taken {
        let me = thread_id();
        if self.owner() == me {
            self.recursion.fetch_add(1, Ordering::AcqRel);
            return Taken::Yes;
        }
        if self
            .owner
            .compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Taken::No;
        }
        self.recursion.store(1, Ordering::Release);
        if self.abandoned.swap(false, Ordering::AcqRel) {
            Taken::Abandoned
        } else {
            Taken::Yes
        }
    }

    fn ready(&self) -> bool {
        let owner = self.owner();
        owner == 0 || owner == thread_id()
    }

    /// A take that said [`Taken::Abandoned`] is given back abandoned, so the next owner is told.
    fn untake(&self, taken: Taken) {
        if taken == Taken::Abandoned {
            self.abandoned.store(true, Ordering::Release);
        }
        let _ = self.release();
    }
}

/// The most words one [`wait`] sleeps on: `futex_waitv`'s limit.
pub const MAX_OBJECTS: usize = futex::MAX_WORDS;

/// Whether this kernel can run [`wait`] on several words: it needs `futex_waitv`, Linux 5.16.
pub fn supported() -> Result<(), String> {
    if futex::has_waitv() {
        return Ok(());
    }
    Err("multi-object waits need WaitOnAddress polling, which is unavailable".to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// A wait on any: the first object in order that could be taken, taken.
    Object {
        index: usize,
        abandoned: bool,
    },
    /// A wait on all: every object taken at once; `abandoned` when a mutex among them was.
    All {
        abandoned: bool,
    },
    /// The `alert` object could be taken before the objects were (it is not taken).
    Alert,
    TimedOut,
}

/// Waits until one of `objects` can be taken (or, with `all`, every one of them), takes it (them)
/// and says which; or until `alert` is ready, which it does not take (an alertable wait's queue);
/// or until `timeout` passes (at once for a zero timeout). The objects are looked at before
/// `alert`, so a ready object wins. At most [`MAX_OBJECTS`] words in all; nothing is allocated.
///
/// A wait on all takes the objects one by one and gives back what it took when one cannot be
/// taken: another wait can see one of them taken for that moment, where Windows takes them at
/// once.
///
/// A set or a release wakes as many sleepers as can take, so a sleeper woken for one object that
/// ends on another, or not at all, or sleeps again, passes the wake on to the objects it leaves
/// takeable.
///
/// A sleeping wait is in [`standing`]'s table.
///
/// # Panics
/// On more than one word, on a kernel without `futex_waitv`, which [`supported`] refuses at
/// start; and on no objects or more than [`MAX_OBJECTS`] words.
pub fn wait(
    objects: &[&dyn Waitable],
    all: bool,
    alert: Option<&dyn Waitable>,
    timeout: Option<Duration>,
) -> Ended {
    wait_named(objects, &[], all, alert, timeout)
}

fn waiting(objects: &[&dyn Waitable], names: &[u64]) -> pengvin_probe::Waiting {
    use pengvin_probe::Wait;
    let first = objects[0];
    let (kind, holder) = match first.kind() {
        Kind::Mutex => (Wait::TitleMutex, first.holder()),
        Kind::AutoEvent | Kind::ManualEvent => (Wait::TitleEvent, 0),
        Kind::Semaphore => (Wait::TitleSemaphore, 0),
        Kind::Other => (Wait::Object, 0),
    };
    pengvin_probe::waiting(kind, holder, names.first().copied().unwrap_or(0) as usize)
}

pub fn wait_named(
    objects: &[&dyn Waitable],
    names: &[u64],
    all: bool,
    alert: Option<&dyn Waitable>,
    timeout: Option<Duration>,
) -> Ended {
    let words = objects.len() + usize::from(alert.is_some());
    assert!(
        !objects.is_empty() && words <= MAX_OBJECTS,
        "a wait on {words} words"
    );
    if words == 1 {
        return wait_on::<1>(objects, names, all, None, timeout);
    }
    static WAITV: OnceLock<bool> = OnceLock::new();
    assert!(
        *WAITV.get_or_init(futex::has_waitv),
        "{}",
        supported().err().unwrap_or_default()
    );
    wait_on::<MAX_OBJECTS>(objects, names, all, alert, timeout)
}

fn wait_on<const N: usize>(
    objects: &[&dyn Waitable],
    names: &[u64],
    all: bool,
    alert: Option<&dyn Waitable>,
    timeout: Option<Duration>,
) -> Ended {
    let words = objects.len() + usize::from(alert.is_some());
    let word = |i: usize| {
        if i < objects.len() {
            objects[i].word()
        } else {
            alert.map_or(objects[0].word(), |a| a.word())
        }
    };
    let deadline = timeout.map(|t| clock::monotonic().saturating_add(t));
    let until = deadline.map_or(clock::Deadline::Never, clock::Deadline::Monotonic);
    let until_any = deadline.map(clock::Deadline::Monotonic);
    let mut seen = [0u32; N];
    let mut on = [0usize; N];
    let mut slept = false;
    let mut asleep = None;
    let role = if N == 1 && timeout.is_none() {
        handoff::role()
    } else {
        handoff::Role::None
    };
    let mut handoff = handoff::left(role);
    let mut probed: Option<pengvin_probe::Waiting> = None;
    loop {
        for (i, value) in seen[..words].iter_mut().enumerate() {
            *value = word(i).load(Ordering::Acquire);
        }
        let ended = if all { take_all(objects) } else { take_first(objects) }
            .or_else(|| alert.filter(|a| a.ready()).map(|_| Ended::Alert))
            .or_else(|| deadline.filter(|&d| clock::monotonic() >= d).map(|_| Ended::TimedOut));
        if slept {
            pass_on(objects, ended);
        }
        if let Some(ended) = ended {
            if let (Some(probed), Ended::Object { index, .. }) = (probed.as_mut(), ended) {
                probed.by(objects[index].by());
            }
            return ended;
        }
        if handoff != 0 {
            let ticks = std::mem::take(&mut handoff);
            let driver = role == handoff::Role::Driver;
            let watched = match objects[0].kind() {
                Kind::AutoEvent => true,
                Kind::ManualEvent => driver,
                _ => false,
            };
            if watched && driver && pengvin_probe::ON {
                probed.get_or_insert_with(|| waiting(objects, names));
            }
            if watched && handoff::changed(word(0), seen[0], ticks) {
                continue;
            }
        }
        let mut sleeping = 0;
        for (i, object) in objects.iter().enumerate() {
            if !all || !object.ready() {
                on[sleeping] = i;
                sleeping += 1;
            }
        }
        if sleeping == 0 {
            std::thread::yield_now();
            continue;
        }
        if alert.is_some() {
            on[sleeping] = objects.len();
            sleeping += 1;
        }
        if asleep.is_none() {
            let registrations = std::array::from_fn::<_, N, _>(|i| {
                let object = objects.get(i).copied().or(alert.filter(|_| i == objects.len()))?;
                object.sleepers().map(handoff::Registered::new)
            });
            asleep = Some((registrations, standing::enter(objects, names, all, alert.is_some())));
            if (0..words).any(|i| word(i).load(Ordering::SeqCst) != seen[i]) {
                continue;
            }
        }
        if pengvin_probe::ON {
            probed.get_or_insert_with(|| waiting(objects, names));
        }
        if sleeping == 1 {
            let rescue = handoff::stall().filter(|_| N == 1 && timeout.is_none());
            if let Some(rescue) = rescue {
                let look = clock::Deadline::Monotonic(clock::monotonic() + handoff::STALL_AFTER);
                if futex::wait(word(on[0]), seen[on[0]], look) == futex::Woke::TimedOut {
                    rescue();
                }
            } else {
                futex::wait(word(on[0]), seen[on[0]], until);
            }
        } else {
            futex::wait_any(
                sleeping,
                |k| (word(on[k]), seen[on[k]]),
                until_any,
            );
        }
        slept = true;
    }
}

fn take_first(objects: &[&dyn Waitable]) -> Option<Ended> {
    objects
        .iter()
        .enumerate()
        .find_map(|(index, o)| match o.take() {
            Taken::No => None,
            Taken::Yes => Some(Ended::Object {
                index,
                abandoned: false,
            }),
            Taken::Abandoned => Some(Ended::Object {
                index,
                abandoned: true,
            }),
        })
}

fn take_all(objects: &[&dyn Waitable]) -> Option<Ended> {
    if !objects.iter().all(|o| o.ready()) {
        return None;
    }
    let mut took = [Taken::No; MAX_OBJECTS];
    for (i, o) in objects.iter().enumerate() {
        took[i] = o.take();
        if took[i] == Taken::No {
            for (taken, &how) in objects[..i].iter().zip(&took[..i]).rev() {
                taken.untake(how);
            }
            return None;
        }
    }
    Some(Ended::All {
        abandoned: took[..objects.len()].contains(&Taken::Abandoned),
    })
}

/// Waits until one of `objects` can be taken, takes the first of them in order and returns its
/// index; `None` once `timeout` passes, or for no objects or more than [`MAX_OBJECTS`] (see
/// [`wait`]).
pub fn wait_any(objects: &[&dyn Waitable], timeout: Option<Duration>) -> Option<usize> {
    if objects.is_empty() || objects.len() > MAX_OBJECTS {
        return None;
    }
    match wait(objects, false, None, timeout) {
        Ended::Object { index, .. } => Some(index),
        _ => None,
    }
}

fn pass_on(objects: &[&dyn Waitable], ended: Option<Ended>) {
    for (i, object) in objects.iter().enumerate() {
        let ended_here = match ended {
            Some(Ended::Object { index, .. }) => index == i,
            Some(Ended::All { .. }) => true,
            _ => false,
        };
        if !ended_here && object.ready() {
            futex::wake(object.word(), 1);
        }
    }
}
