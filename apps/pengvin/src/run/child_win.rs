//! Supervising a child PengVIn process on Windows: a Job Object for the whole process tree, a
//! console control handler for Ctrl+C, plain pipes for its output, and a loopback connection for
//! the run channel.

use std::fs::File;
use std::io::{PipeReader, Read, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use serde::Serialize;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};

use crate::logging;

use super::channel::{self, Message};
use super::failure::{At, Failure};
use super::report::{Event, Reporter};
use super::spec::{Prepared, Spec};

static CHILD_JOB: AtomicIsize = AtomicIsize::new(0);
static CHILD_PID: AtomicI32 = AtomicI32::new(0);
static STOPPED: AtomicBool = AtomicBool::new(false);
static SIGNALLED: AtomicBool = AtomicBool::new(false);
static STOPS: AtomicI32 = AtomicI32::new(0);
static WATCHES: AtomicUsize = AtomicUsize::new(0);
const MAX_LOG_LINE: usize = 1 << 20;

/// Writes the title's output to the run log a line at a time with the colour codes removed,
/// so a code cut by the end of one read is not left half in the file.
struct PlainLog<W: Write> {
    out: W,
    pending: Vec<u8>,
    /// A line longer than this is written before it ends.
    limit: usize,
}

impl<W: Write> PlainLog<W> {
    fn new(out: W) -> Self {
        Self { out, pending: Vec::new(), limit: MAX_LOG_LINE }
    }

    fn write(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        let end = self.pending.iter().rposition(|&byte| byte == b'\n').map_or(0, |at| at + 1);
        let end = if end == 0 && self.pending.len() > self.limit {
            self.pending.len()
        } else {
            end
        };
        let _ = self.out.write_all(&logging::without_codes(&self.pending[..end]));
        self.pending.drain(..end);
    }

    fn finish(mut self) -> W {
        let _ = self.out.write_all(&logging::without_codes(&self.pending));
        self.out
    }
}

fn kill_tree() {
    let job = CHILD_JOB.load(Ordering::SeqCst);
    if job != 0 {
        // SAFETY: the job handle stays open for the process lifetime (never closed), so it is
        // always valid here.
        unsafe { TerminateJobObject(job as HANDLE, 1) };
        return;
    }
    let pid = CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: OpenProcess returns null when the process has gone.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid as u32) };
        if !handle.is_null() {
            // SAFETY: a valid process handle opened with PROCESS_TERMINATE.
            unsafe {
                TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }
}

pub fn stop() {
    STOPPED.store(true, Ordering::SeqCst);
    let _again = STOPS.fetch_add(1, Ordering::SeqCst) > 0;
    kill_tree();
}

unsafe extern "system" fn on_ctrl(_kind: u32) -> i32 {
    SIGNALLED.store(true, Ordering::SeqCst);
    stop();
    1
}

pub struct Watch(());

pub fn watch() -> Watch {
    // Only the outermost watch resets the stop state and installs the handler.
    if WATCHES.fetch_add(1, Ordering::SeqCst) == 0 {
        STOPPED.store(false, Ordering::SeqCst);
        SIGNALLED.store(false, Ordering::SeqCst);
        STOPS.store(0, Ordering::SeqCst);
        // SAFETY: the handler has static lifetime.
        unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
    }
    Watch(())
}

impl Drop for Watch {
    fn drop(&mut self) {
        if WATCHES.fetch_sub(1, Ordering::SeqCst) == 1 {
            // SAFETY: removes the handler `watch` installed.
            unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 0) };
        }
    }
}

pub fn stopped() -> bool {
    STOPPED.load(Ordering::SeqCst)
}

pub fn signalled() -> bool {
    SIGNALLED.load(Ordering::SeqCst)
}

pub struct Tracked(());

pub fn track(group: i32) -> Tracked {
    CHILD_PID.store(group, Ordering::SeqCst);
    if stopped() {
        kill_tree();
    }
    Tracked(())
}

impl Drop for Tracked {
    fn drop(&mut self) {
        CHILD_PID.store(0, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

impl Exit {
    pub fn code(self) -> i32 {
        match self {
            Self::Code(code) => code,
            Self::Signal(signal) => 128 + signal,
        }
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        ExitCode::from(u8::try_from(exit.code()).unwrap_or(u8::MAX))
    }
}

pub struct Ran {
    pub exit: Exit,
    pub said: Vec<Message>,
    pub stop: Option<Stop>,
    pub transport_errors: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    Cancelled,
    StartupTimeout,
    WarmupTimeout,
    Timeout,
}

pub(crate) type Listener<'a> = dyn Fn(&Message, u64) + Sync + 'a;

pub(crate) struct Supervision<'a> {
    pub spawned: &'a dyn Fn(i32),
    pub heard: &'a Listener<'a>,
    pub stop: &'a dyn Fn() -> Option<Stop>,
}

pub fn run<H: Serialize>(
    spec: &Spec<H>,
    reporter: &Reporter,
    log: Option<&File>,
) -> Result<Option<Ran>, Failure> {
    watched(spec, reporter, log, &|_| {})
}

pub fn watched<H: Serialize>(
    spec: &Spec<H>,
    reporter: &Reporter,
    log: Option<&File>,
    spawned: &dyn Fn(i32),
) -> Result<Option<Ran>, Failure> {
    watched_with_messages(spec, reporter, log, spawned, &|_, _| {})
}

pub(crate) fn watched_with_messages<H: Serialize>(
    spec: &Spec<H>,
    reporter: &Reporter,
    log: Option<&File>,
    spawned: &dyn Fn(i32),
    heard: &Listener<'_>,
) -> Result<Option<Ran>, Failure> {
    supervise(spec, reporter, log, spawned, heard, None)
}

pub(crate) fn supervised<H: Serialize>(
    spec: &Spec<H>,
    reporter: &Reporter,
    log: Option<&File>,
    supervision: Supervision<'_>,
) -> Result<Option<Ran>, Failure> {
    supervise(
        spec,
        reporter,
        log,
        supervision.spawned,
        supervision.heard,
        Some(supervision.stop),
    )
}

/// Accepts the child's channel connection once it starts, in the background.
fn accept_in_background(listener: std::net::TcpListener, done: Arc<AtomicBool>) -> mpsc::Receiver<std::net::TcpStream> {
    let (sender, receiver) = mpsc::channel();
    let _ = std::thread::Builder::new().name("pengvin channel accept".into()).spawn(move || {
        while !done.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    let _ = sender.send(stream);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    receiver
}

pub(super) fn supervise<H: Serialize>(
    spec: &Spec<H>,
    reporter: &Reporter,
    log: Option<&File>,
    spawned: &dyn Fn(i32),
    heard_message: &Listener<'_>,
    stop: Option<&dyn Fn() -> Option<Stop>>,
) -> Result<Option<Ran>, Failure> {
    let Prepared { mut command, files, note, channel } = spec.prepare()?;
    if let Some(note) = note {
        reporter.note(note);
    }
    let (output, sink) = std::io::pipe().at("a pipe")?;
    command.stdout(sink.try_clone().at("a pipe")?).stderr(sink);
    if stopped() {
        return Ok(None);
    }
    let mut child = command.spawn().at(format_args!(
        "starting {}",
        command.get_program().to_string_lossy()
    ))?;
    let pid = child.id() as i32;
    // The job owns the child and everything it starts: `stop` ends the tree in one call, and the
    // job's kill-on-close limit takes it down if this process dies.
    // SAFETY: no attributes and no name.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if !job.is_null() {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: a live job handle and a valid limits structure.
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            use std::os::windows::io::AsRawHandle;
            AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE);
        }
        CHILD_JOB.store(job as isize, Ordering::SeqCst);
    }
    CHILD_PID.store(pid, Ordering::SeqCst);
    if stopped() {
        kill_tree();
    }
    spawned(pid);
    drop(command);
    drop(files);

    let channel_done = Arc::new(AtomicBool::new(false));
    let accepted = channel.map(|listener| accept_in_background(listener, Arc::clone(&channel_done)));

    let mut said = Vec::new();
    let mut transport_errors = 0;
    let waited = std::thread::scope(|scope| {
        let mut log = log.and_then(|file| file.try_clone().ok()).map(PlainLog::new);
        scope.spawn(move || {
            let mut output: PipeReader = output;
            let mut chunk = [0u8; 16384];
            loop {
                match output.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => {
                        if let Some(log) = &mut log {
                            log.write(&chunk[..read]);
                        }
                        reporter.output(&chunk[..read]);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            if let Some(log) = log {
                log.finish();
            }
        });
        let heard_done = Arc::clone(&channel_done);
        let heard = scope.spawn(move || {
            let mut heard = Vec::new();
            let mut lost = 0u64;
            let stream = match accepted {
                Some(receiver) => loop {
                    match receiver.recv_timeout(Duration::from_millis(50)) {
                        Ok(stream) => break Some(stream),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if heard_done.load(Ordering::Relaxed) {
                                break None;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break None,
                    }
                },
                None => None,
            };
            if let Some(stream) = stream {
                lost = channel::listen(stream, |message, lost| {
                    heard_message(&message, lost);
                    match message {
                        Message::Readings { data } => {
                            super::emit(pengvin_core::measurement::Event::Readings { data })
                        }
                        Message::Progress(progress) => reporter.event(Event::Shaders(progress)),
                        Message::BenchmarkRun { .. } | Message::Performance { .. } | Message::Round(_) => {}
                        other => heard.push(other),
                    }
                });
            }
            (heard, lost)
        });
        let waited: std::io::Result<(std::process::ExitStatus, Option<Stop>)> = match stop {
            Some(stop) => loop {
                if let Some(reason) = stop() {
                    kill_tree();
                    break child.wait().map(|status| (status, Some(reason)));
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        kill_tree();
                        break Ok((status, None));
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                    Err(error) => break Err(error),
                }
            },
            None => {
                let status = child.wait();
                kill_tree();
                status.map(|status| (status, None))
            }
        };
        channel_done.store(true, Ordering::Relaxed);
        if let Ok((heard, lost)) = heard.join() {
            said = heard;
            transport_errors = lost;
        }
        waited
    });
    CHILD_JOB.store(0, Ordering::SeqCst);
    CHILD_PID.store(0, Ordering::SeqCst);
    let (status, stop) = waited.at("waiting for the child")?;
    // The launcher copies only the last 300 lines. Keep the build with the failure,
    // even if the child died partway through its last line.
    if !status.success()
        && let Some(mut log) = log
    {
        let _ = writeln!(log);
        reporter.output(b"\n");
        reporter.log_build(log);
    }
    let exit = match status.code() {
        Some(code) => Exit::Code(code),
        None => Exit::Signal(1),
    };
    Ok(Some(Ran { exit, said, stop, transport_errors }))
}
