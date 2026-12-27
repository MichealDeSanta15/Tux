//! Process state management: clean suspension and exit of the title. Windows version of the
//! same API: registered state-change routines, exit deferrals, an instance lock and a last-resort
//! exit thread.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use pengvin_linux::crash::external::{self, Stage};
use pengvin_probe::{Condvar, Mutex as PMutex, MutexGuard};

use crate::winerror::{ERROR_INVALID_PARAMETER, ERROR_SHARING_VIOLATION};

pub type Routine = unsafe extern "win64" fn(flag: u8, context: *mut c_void);

type Registration = (usize, Routine, usize);

static ROUTINES: PMutex<Vec<Registration>> = PMutex::new(Vec::new());
static CONSTRAINED: PMutex<Vec<Registration>> = PMutex::new(Vec::new());

fn routines() -> MutexGuard<'static, Vec<Registration>> {
    ROUTINES.lock().unwrap_or_else(|e| e.into_inner())
}

fn constrained() -> MutexGuard<'static, Vec<Registration>> {
    CONSTRAINED.lock().unwrap_or_else(|e| e.into_inner())
}

pub const EXIT_DEADLINE: Duration = Duration::from_secs(4);
const LAST_RESORT: Duration = Duration::from_secs(15);

static DEFERRALS: Mutex<Option<usize>> = Mutex::new(Some(0));
static DRAINED: Condvar = Condvar::new();

pub struct ExitDeferral(());

pub fn defer_exit() -> Option<ExitDeferral> {
    let mut pending = DEFERRALS.lock().unwrap_or_else(|e| e.into_inner());
    *pending.as_mut()? += 1;
    Some(ExitDeferral(()))
}

impl Drop for ExitDeferral {
    fn drop(&mut self) {
        let mut pending = DEFERRALS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = pending.as_mut() {
            *count -= 1;
            if *count == 0 {
                DRAINED.notify_all();
            }
        }
    }
}

fn register(
    mut list: MutexGuard<'static, Vec<Registration>>,
    routine: Option<Routine>,
    context: *mut c_void,
    registration: *mut usize,
) -> u32 {
    let Some(routine) = routine else {
        return ERROR_INVALID_PARAMETER;
    };
    if registration.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    list.push((id, routine, context as usize));
    // SAFETY: checked non-null; the caller passes room for its registration.
    unsafe { registration.write(id) };
    0
}

/// # Safety
/// `registration` is null or writable.
pub unsafe extern "win64" fn RegisterAppStateChangeNotification(
    routine: Option<Routine>,
    context: *mut c_void,
    registration: *mut usize,
) -> u32 {
    register(routines(), routine, context, registration)
}

pub extern "win64" fn UnregisterAppStateChangeNotification(registration: usize) {
    routines().retain(|&(id, ..)| id != registration);
}

/// # Safety
/// `registration` is null or writable.
pub unsafe extern "win64" fn RegisterAppConstrainedChangeNotification(
    routine: Option<Routine>,
    context: *mut c_void,
    registration: *mut usize,
) -> u32 {
    register(constrained(), routine, context, registration)
}

pub extern "win64" fn UnregisterAppConstrainedChangeNotification(registration: usize) {
    constrained().retain(|&(id, ..)| id != registration);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Then {
    Exit,
    /// Ended for signal `n`: exit `128 + n`.
    Signal(i32),
    Exec(Vec<std::ffi::OsString>),
}

impl Then {
    fn status(&self, done: bool, on_clean_exit: Option<fn() -> bool>) -> i32 {
        match self {
            Then::Exit if done => {
                if on_clean_exit.is_some_and(|notify| !notify()) {
                    tracing::error!("could not notify the launcher to restart");
                    return 1;
                }
                0
            }
            Then::Signal(n) => 128 + n,
            Then::Exit | Then::Exec(_) => 1,
        }
    }
}

static THEN: Mutex<Option<Then>> = Mutex::new(None);
static AFTER_SUSPEND: OnceLock<fn()> = OnceLock::new();
static SUSPENDED: AtomicBool = AtomicBool::new(false);

pub fn after_suspend(callback: fn()) {
    let _ = AFTER_SUSPEND.set(callback);
}

pub fn end_title(why: &'static str) {
    end_title_then(why, Then::Exit);
}

static ENDING: AtomicBool = AtomicBool::new(false);
static DRAWN: AtomicBool = AtomicBool::new(false);

pub fn drawn() {
    if !DRAWN.load(Ordering::Relaxed) {
        DRAWN.store(true, Ordering::SeqCst);
    }
}

pub fn ending() -> bool {
    ENDING.load(Ordering::Acquire)
}

pub fn end_title_then(why: &'static str, then: Then) {
    begin(why, then, None);
}

static HELD: OnceLock<Instance> = OnceLock::new();

struct Instance {
    _file: std::fs::File,
}

/// The launcher keeps a copy of the instance lock while it replaces this process.
pub fn can_restart() -> bool {
    HELD.get().is_some() && !ENDING.load(Ordering::SeqCst)
}

/// Only the first close wins.
pub fn restart_title(notify: fn() -> bool) -> bool {
    can_restart() && begin("restart requested", Then::Exit, Some(notify))
}

fn begin(why: &'static str, then: Then, on_clean_exit: Option<fn() -> bool>) -> bool {
    if ENDING.swap(true, Ordering::SeqCst) {
        return false;
    }
    external::stage(Stage::Suspending);
    *THEN.lock().unwrap_or_else(|e| e.into_inner()) = Some(then);
    let exit_by = Instant::now() + EXIT_DEADLINE;
    let (constrain, suspend) = if DRAWN.load(Ordering::SeqCst) {
        let constrain: Vec<_> = constrained().iter().map(|r| r.0).collect();
        let suspend: Vec<_> = routines().iter().map(|r| r.0).collect();
        tracing::info!(constrained = constrain.len(), routines = suspend.len(), "{why}: suspending the title");
        (constrain, suspend)
    } else {
        tracing::info!("{why}: the title has not drawn yet and has nothing to suspend");
        (Vec::new(), Vec::new())
    };
    let last = pengvin_linux::thread::spawn(pengvin_linux::thread::Class::Background, "title last resort", 0, move || {
        end_anyway(exit_by + LAST_RESORT)
    });
    if let Err(e) = last {
        tracing::error!("no thread to end the process from as a last resort: {e}");
    }
    let suspending = crate::thread::spawn_title_thread("title suspend", 0, move || {
        constrain_then_suspend(&constrain, &suspend);
        SUSPENDED.store(true, Ordering::SeqCst);
        if let Some(callback) = AFTER_SUSPEND.get() {
            callback();
        }
        finish("title suspended", true, exit_by, on_clean_exit);
    });
    let suspending = match suspending {
        Ok(thread) => Some(thread),
        Err(e) => {
            tracing::error!("no thread to run the suspend routines on: {e}");
            None
        }
    };
    let deadline =
        pengvin_linux::thread::spawn(pengvin_linux::thread::Class::Background, "title suspend deadline", 0, move || {
            std::thread::sleep(exit_by.saturating_duration_since(Instant::now()));
            let at_work = suspending.as_ref().is_some_and(|thread| !thread.is_finished());
            match (SUSPENDED.load(Ordering::SeqCst), at_work) {
                (true, true) => {
                    finish("title suspended, the work after it did not end in time", true, exit_by, on_clean_exit);
                }
                (true, false) => {
                    finish("title suspended, the work after it stopped short", false, exit_by, None);
                }
                (false, _) => {
                    external::overdue();
                    finish("title did not finish suspending in time", false, exit_by, None);
                }
            }
        });
    if let Err(e) = deadline {
        tracing::error!("no thread to keep the suspend deadline on: {e}");
    }
    true
}

/// Ends the process at `by`, however the close stands.
fn end_anyway(by: Instant) -> ! {
    while let Some(wait) = by.checked_duration_since(Instant::now()) {
        std::thread::sleep(wait);
    }
    eprintln!("PengVIn: the title was closed and the process did not end; ending it now");
    pengvin_linux::sys::exit_now(1)
}

fn finish(how: &str, done: bool, exit_by: Instant, on_clean_exit: Option<fn() -> bool>) {
    let mut then = THEN.lock().unwrap_or_else(|e| e.into_inner());
    let then = then.take().unwrap_or(Then::Exit);
    let pending = DEFERRALS.lock().unwrap_or_else(|e| e.into_inner());
    let (mut pending, _) = DRAINED
        .wait_timeout_while(pending, exit_by.saturating_duration_since(Instant::now()), |n| *n != Some(0))
        .unwrap_or_else(|e| e.into_inner());
    let remaining = pending.take().unwrap_or_default();
    drop(pending);
    if remaining != 0 {
        external::stage(Stage::SavePending);
        tracing::warn!(remaining, "the exit deadline expired with work still pending");
    }
    let complete = done && remaining == 0;
    if complete && matches!(then, Then::Signal(_)) {
        external::stage(Stage::Interrupted);
    }
    let mut status = then.status(complete, on_clean_exit);
    tracing::info!(status, "{how}; ending the title");
    if remaining == 0
        && let Then::Exec(args) = &then
    {
        let spawned = std::env::current_exe().and_then(|exe| {
            pengvin_linux::sys::flush_before_exit();
            std::process::Command::new(exe).args(args).spawn().map(|_| ())
        });
        if let Err(error) = spawned {
            external::stage(Stage::RelaunchFailed);
            tracing::error!(%error, ?args, "relaunch failed; the title just ends");
            status = 1;
        }
    }
    pengvin_linux::sys::exit_now(status);
}

unsafe extern "system" fn on_ctrl(event: u32) -> i32 {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT};
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT) {
        end_title("console control");
        1
    } else {
        0
    }
}

/// Ends the title cleanly on Ctrl+C, Ctrl+Break, console close and shutdown.
pub fn end_on_signals() -> Result<(), String> {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    // SAFETY: `on_ctrl` is a plain handler with static lifetime.
    let ok = unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
    if ok != 0 {
        Ok(())
    } else {
        Err("SetConsoleCtrlHandler failed".into())
    }
}

#[derive(Debug)]
enum Refused {
    Held(std::path::PathBuf),
    Failed(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Held(path) => write!(
                f,
                "another pengvin is running this title on the same data folder (it holds {}); \
                 two would write one save",
                path.display()
            ),
            Refused::Failed(why) => f.write_str(why),
        }
    }
}

fn lock_instance(path: &std::path::Path) -> Result<std::fs::File, Refused> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::windows::fs::OpenOptionsExt;
    // The file stays readable to the child process running the title: the lock is a byte-range
    // lock, and the file holds the id of the process that took it.
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .share_mode(0x1 | 0x2) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .open(path)
        .map_err(|error| {
            if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) || error.kind() == std::io::ErrorKind::PermissionDenied {
                Refused::Held(path.to_owned())
            } else {
                Refused::Failed(format!("{}: {error}", path.display()))
            }
        })?;
    if !crate::fs::try_lock_exclusive(&file) {
        return Err(Refused::Held(path.to_owned()));
    }
    // Byte 0 is the locked byte; the holder's process id is written after it so another process
    // can read it (byte-range locks are mandatory for reads on Windows).
    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(8));
    let _ = write!(file, "{}", std::process::id());
    Ok(file)
}

/// The process id of the holder recorded in the lock file, if readable.
fn recorded_holder(path: &std::path::Path) -> Option<u32> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(8)).ok()?;
    let mut text = String::new();
    file.read_to_string(&mut text).ok()?;
    text.trim().parse().ok()
}

pub fn reserve_instance(path: &std::path::Path) -> Result<std::fs::File, String> {
    lock_instance(path).map_err(|refused| refused.to_string())
}

/// The id of this process's parent, which the launcher is when it runs the title.
fn parent_pid() -> Option<u32> {
    use std::ffi::c_void;
    #[repr(C)]
    struct ProcessBasicInformation {
        exit_status: isize,
        peb_base: *mut c_void,
        affinity_mask: usize,
        base_priority: i32,
        pid: usize,
        parent_pid: usize,
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process: *mut c_void,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
    }
    let mut info: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    // SAFETY: ProcessBasicInformation (class 0) with a writable buffer of the right size.
    let status = unsafe {
        NtQueryInformationProcess(
            (-1isize) as *mut c_void,
            0,
            (&raw mut info).cast(),
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    (status >= 0).then_some(info.parent_pid as u32)
}

pub fn hold_instance(path: &std::path::Path) -> Result<(), String> {
    match lock_instance(path) {
        Ok(file) => {
            let _ = HELD.set(Instance { _file: file });
            Ok(())
        }
        Err(Refused::Held(_)) => {
            // The launcher runs the title as its child and already holds this lock for the run:
            // like the inherited open file description on Unix, the child shares that hold.
            let holder = recorded_holder(path);
            if holder.is_some() && holder == parent_pid() {
                Ok(())
            } else {
                Err(Refused::Held(path.to_owned()).to_string())
            }
        }
        Err(other) => Err(other.to_string()),
    }
}

/// console does when it suspends a title.
fn constrain_then_suspend(constrain: &[usize], suspend: &[usize]) {
    notify(constrained, constrain);
    notify(routines, suspend);
}

fn notify(registered: fn() -> MutexGuard<'static, Vec<Registration>>, ids: &[usize]) {
    for id in ids {
        let current = registered().iter().find(|r| r.0 == *id).copied();
        let Some((_, routine, context)) = current else { continue };
        // SAFETY: a routine the title registered, with its own context.
        unsafe { routine(1, context as *mut c_void) };
    }
}

pub fn resolve(_dll: &str, name: &str) -> Option<usize> {
    resolve_exports! { name;
        RegisterAppStateChangeNotification, UnregisterAppStateChangeNotification,
        RegisterAppConstrainedChangeNotification, UnregisterAppConstrainedChangeNotification,
    }
}
