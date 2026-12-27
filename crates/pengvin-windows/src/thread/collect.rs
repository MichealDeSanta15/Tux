//! Thread stack collection. On Windows this is a placeholder that keeps the API; the Linux
//! implementation signals every thread with a real-time signal and reads `/proc`.

use std::time::Duration;

/// A thread's integer registers in machine order (rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi,
/// r8..r15), and rip.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub gpr: [u64; 16],
    pub rip: u64,
}

pub const CAP: usize = 512 * 1024;
pub const WAIT: Duration = Duration::from_millis(100);
pub const RSP: usize = 4;
pub const RBP: usize = 5;

impl Registers {
    pub fn rsp(&self) -> u64 {
        self.gpr[RSP]
    }

    /// The registers of a Win32 `CONTEXT` (x64).
    pub fn from_context(ctx: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT) -> Self {
        Self {
            gpr: [
                ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi, ctx.R8,
                ctx.R9, ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15,
            ],
            rip: ctx.Rip,
        }
    }
}

/// Installs whatever the platform needs for stack collection.
pub fn install() -> Result<(), String> {
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Answered,
    Masks,
    Late,
    Exited,
    NotAsked,
    Unsent(i32),
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Answered => f.write_str("answered"),
            Self::Masks => f.write_str("masks the signal"),
            Self::Late => write!(f, "did not answer in {} ms", WAIT.as_millis()),
            Self::Exited => f.write_str("exited"),
            Self::NotAsked => f.write_str("not asked"),
            Self::Unsent(errno) => write!(f, "could not be signalled (errno {errno})"),
        }
    }
}

#[derive(Debug)]
pub struct Thread {
    pub tid: i32,
    pub name: String,
    pub state: State,
    pub registers: Registers,
    pub stack: Vec<u8>,
    pub cpus: Vec<usize>,
    pub syscall: Option<Syscall>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syscall {
    Running,
    Blocked {
        nr: Option<u64>,
        sp: u64,
        pc: u64,
    },
}

/// Parses the text of `/proc/<pid>/task/<tid>/syscall`.
pub fn parse_syscall(text: &str) -> Option<Syscall> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields == ["running"] {
        return Some(Syscall::Running);
    }
    if fields.len() != 3 && fields.len() != 9 {
        return None;
    }
    let hex = |f: &str| u64::from_str_radix(f.strip_prefix("0x")?, 16).ok();
    let nr = match fields[0].parse::<i64>().ok()? {
        -1 => None,
        n if n >= 0 => Some(n as u64),
        _ => return None,
    };
    let sp = hex(fields[fields.len() - 2])?;
    let pc = hex(fields[fields.len() - 1])?;
    Some(Syscall::Blocked { nr, sp, pc })
}

pub fn syscall_name(_nr: u64) -> Option<&'static str> {
    None
}

pub fn describe(syscall: &Syscall, place: impl Fn(u64) -> String) -> String {
    match *syscall {
        Syscall::Running => "running".to_owned(),
        Syscall::Blocked { nr, sp, pc } => format!(
            "blocked in syscall {} at sp {:#x} pc {}",
            nr.map_or_else(|| "?".to_owned(), |n| n.to_string()),
            sp,
            place(pc)
        ),
    }
}

pub fn cpu_list(cpus: &[usize]) -> String {
    cpus.iter().map(usize::to_string).collect::<Vec<_>>().join(",")
}

pub(crate) fn send(_pid: i32, _tid: i32, _sig: i32, _value: u64) -> Result<(), i32> {
    Err(1)
}

pub fn collect() -> Result<Vec<Thread>, String> {
    Err("thread stack collection is not implemented on Windows yet".to_owned())
}

pub fn dump(tag: Option<&str>) {
    let report = report(tag);
    if !report.is_empty() {
        tracing::warn!(%report, "thread dump");
    }
}

pub fn report(tag: Option<&str>) -> String {
    match collect() {
        Ok(threads) if threads.is_empty() => String::new(),
        Ok(threads) => {
            let mut out = format!("== {} thread(s) {}\n", threads.len(), tag.unwrap_or(""));
            for thread in threads {
                out.push_str(&format!("tid {} {} {}\n", thread.tid, thread.name, thread.state));
            }
            out
        }
        Err(why) => format!("== no thread dump ({}): {why}\n", tag.unwrap_or("")),
    }
}
