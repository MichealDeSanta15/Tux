//! Crash reporting on Windows: the fault router's `Crash` place writes a dump and hands the
//! exception to the shared-memory channel for the supervisor.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::fault::{self, FaultContext, FaultInfo, Order, SIGNALS};

pub mod external;

const MAX_PATH: usize = 4096;
const STACK_DUMP_BYTES: usize = 4096;
const STACK_ROW_BYTES: usize = 32;

static LOG_PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
static LOG_PENDING: std::sync::atomic::AtomicPtr<AtomicBool> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static LOG_QUEUED_BYTES: std::sync::atomic::AtomicPtr<AtomicUsize> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static REPORTING: AtomicBool = AtomicBool::new(false);

pub fn register_log_pending(flag: &'static AtomicBool, queued_bytes: &'static AtomicUsize) {
    LOG_QUEUED_BYTES.store(std::ptr::from_ref(queued_bytes).cast_mut(), Ordering::Release);
    LOG_PENDING.store(std::ptr::from_ref(flag).cast_mut(), Ordering::Release);
}

pub fn install(log_path: Option<&Path>) -> Result<(), String> {
    if let Some(path) = log_path
        && path.as_os_str().len() < MAX_PATH
    {
        let _ = LOG_PATH.set(path.to_path_buf());
    }
    fault::register(Order::Crash, &SIGNALS, on_crash)
}

pub fn instruction_bytes_in_page(at: usize) -> Vec<u8> {
    let mut buf = [0u8; 15];
    if at == 0 {
        return Vec::new();
    }
    let n = (0x1000 - (at & 0xfff)).min(buf.len());
    if n == 0 || !fault::read(at, &mut buf[..n]) {
        return Vec::new();
    }
    buf[..n].to_vec()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRegion<'a> {
    pub start: usize,
    pub end: usize,
    pub perms: [u8; 4],
    pub offset: usize,
    pub path: &'a str,
}

/// Parses one line of a Linux `/proc/self/maps` listing (kept for callers that print such maps).
pub fn parse_maps_line(line: &str) -> Option<MapRegion<'_>> {
    let mut parts = line.split_whitespace();
    let range = parts.next()?;
    let (start_hex, end_hex) = range.split_once('-')?;
    let start = usize::from_str_radix(start_hex, 16).ok()?;
    let end = usize::from_str_radix(end_hex, 16).ok()?;
    let perms: [u8; 4] = parts.next()?.as_bytes().try_into().ok()?;
    let offset = usize::from_str_radix(parts.next()?, 16).ok()?;
    let _dev = parts.next()?;
    let _inode = parts.next()?;
    let path = parts.next().unwrap_or("");
    Some(MapRegion {
        start,
        end,
        perms,
        offset,
        path,
    })
}

pub fn describe_address_in_maps(address: usize, maps: &str) -> String {
    let Some(region) = maps
        .lines()
        .filter_map(parse_maps_line)
        .find(|r| (r.start..r.end).contains(&address))
    else {
        return "nothing mapped there".into();
    };
    let (r, w, x, s) = (
        region.perms[0] == b'r',
        region.perms[1] == b'w',
        region.perms[2] == b'x',
        region.perms[3] == b's',
    );
    let protect = match (r, w, x) {
        (false, false, false) => "no access",
        (true, false, false) => "read-only",
        (true, true, false) => "read-write",
        (false, false, true) => "execute-only",
        (true, false, true) => "read-execute",
        (true, true, true) => "read-write-execute",
        (false, true, false) => "write-only",
        (false, true, true) => "write-execute",
    };
    let mut desc = if s && (r || w || x) {
        format!("{protect} (shared)")
    } else {
        protect.to_owned()
    };
    if !region.path.is_empty() && !region.path.starts_with('[') {
        let name = region.path.rsplit('/').next().unwrap_or(region.path);
        let file_off = region.offset.saturating_add(address - region.start);
        desc.push_str(&format!(", in {name}+{file_off:#x}"));
    } else if !region.path.is_empty() {
        desc.push_str(&format!(", in {}", region.path));
    }
    desc
}

/// Describes what Windows has mapped at `address`: state, protection and, for an image or
/// mapped file, its name.
pub fn describe_address(address: usize) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::Win32::System::Memory::VirtualQuery;
    let mut info: windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION =
        unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer and size.
    let got = unsafe { VirtualQuery(address as *const _, &mut info, size_of_val(&info)) };
    if got == 0 {
        return "nothing mapped there".into();
    }
    let base = info.Protect & 0xff;
    let protect = match base {
        0x01 => "no access",
        0x02 => "read-only",
        0x04 => "read-write",
        0x08 => "write-copy",
        0x10 => "execute",
        0x20 => "execute-read",
        0x40 => "execute-read-write",
        0x80 => "execute-write-copy",
        _ => "unknown protection",
    };
    let state = match info.State {
        0x1000 => "committed",
        0x2000 => "reserved",
        0x10000 => "free",
        _ => "?",
    };
    let mut desc = format!("{protect} ({state})");
    let mut name = [0u16; 512];
    // SAFETY: valid buffer and current process handle.
    let len = unsafe { GetMappedFileNameW(GetCurrentProcess(), address as *const _, name.as_mut_ptr(), name.len() as u32) };
    if len > 0 {
        desc.push_str(&format!(", in {}", String::from_utf16_lossy(&name[..len as usize])));
    }
    let _ = CloseHandle;
    desc
}

fn fault_name(code: u32) -> &'static str {
    match code {
        0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION",
        0xC000_0006 => "EXCEPTION_IN_PAGE_ERROR",
        0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "EXCEPTION_INT_OVERFLOW",
        0xC000_0096 => "EXCEPTION_PRIV_INSTRUCTION",
        0x8000_0004 => "EXCEPTION_SINGLE_STEP",
        0x8000_0003 => "EXCEPTION_BREAKPOINT",
        0xC000_00FD => "EXCEPTION_STACK_OVERFLOW",
        _ => "EXCEPTION",
    }
}

unsafe fn on_crash(code: u32, info: &FaultInfo, ctx: &mut FaultContext) -> bool {
    let breakpoint = code == 0x8000_0003;
    if breakpoint {
        // A title assert can be hit in a loop (a wait helper called again and again): print the
        // first two dumps and then step over the `int3` silently.
        static BREAKS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        if BREAKS.fetch_add(1, Ordering::Relaxed) >= 2 {
            ctx.set_rip(info.at + 1);
            return true;
        }
    } else if REPORTING.swap(true, Ordering::AcqRel) {
        return false;
    }
    external::exception_from_fault(code, info, ctx);
    let mut text = String::new();
    let pid = std::process::id();
    let tid = crate::sys::tid();
    text.push_str("--- pengvin crash dump ---\n");
    text.push_str(&format!(
        "pid={pid} tid={tid} code={code:#x} ({}) at={:#x} address={:#x}\n",
        fault_name(code),
        info.at,
        info.address
    ));
    // SAFETY: the pointers were published from `'static` atomics with Release ordering.
    if let Some(ptr) = unsafe { LOG_PENDING.load(Ordering::Acquire).as_ref() }
        && ptr.load(Ordering::Acquire)
    {
        let bytes = unsafe { LOG_QUEUED_BYTES.load(Ordering::Acquire).as_ref() }
            .map_or(0, |b| b.load(Ordering::Acquire));
        text.push_str(&format!("async_log: still pending ({bytes} bytes queued)\n"));
    }
    let c = ctx.raw();
    text.push_str(&format!(
        "rip={:#018x} rsp={:#018x} rbp={:#018x} eflags={:#010x}\n",
        c.Rip, c.Rsp, c.Rbp, c.EFlags
    ));
    text.push_str(&format!(
        "rax={:#018x} rbx={:#018x} rcx={:#018x} rdx={:#018x}\n",
        c.Rax, c.Rbx, c.Rcx, c.Rdx
    ));
    text.push_str(&format!(
        "rsi={:#018x} rdi={:#018x} r8={:#018x} r9={:#018x}\n",
        c.Rsi, c.Rdi, c.R8, c.R9
    ));
    text.push_str(&format!(
        "r10={:#018x} r11={:#018x} r12={:#018x} r13={:#018x}\n",
        c.R10, c.R11, c.R12, c.R13
    ));
    text.push_str(&format!("r14={:#018x} r15={:#018x}\n", c.R14, c.R15));
    if breakpoint {
        let rdi = c.Rdi as usize;
        let rsi = c.Rsi as usize;
        let mut word = [0u8; 8];
        let val = if rdi != 0 && fault::read(rdi, &mut word) {
            format!("{:#018x}", u64::from_le_bytes(word))
        } else {
            "<unreadable>".to_owned()
        };
        text.push_str(&format!(
            "breakpoint: rdi={rdi:#x} *rdi={val} rsi={rsi:#x} rbx={:#x}\n",
            c.Rbx
        ));
        text.push_str(&format!("  rdi memory: {}\n", describe_address(rdi)));
        let around = crate::mem::around(rdi);
        let info_q = crate::mem::query(rdi);
        text.push_str(&format!("  rdi table: around={around:?} query={info_q:?}\n"));
        let near: Vec<_> = crate::mem::rows()
            .into_iter()
            .filter(|row| row.range.end.saturating_add(0x200_0000) >= rdi && row.range.start <= rdi.saturating_add(0x200_0000))
            .map(|row| format!("{:#x}..{:#x} {:?} {:?} {}", row.range.start, row.range.end, row.state, row.source, row.access.bits()))
            .collect();
        let shown = near.len().min(24);
        text.push_str(&format!("  rdi rows ({} of {}): {:?}\n", shown, near.len(), &near[..shown]));
        if (0x800000..0xc00000).contains(&rdi) {
            let base = rdi & !0x7f;
            let mut q = [0u8; 8];
            let mut words = Vec::new();
            for k in 0..16usize {
                let a = base + k * 8;
                if fault::read(a, &mut q) {
                    words.push(format!("{a:#x}={:#x}", u64::from_le_bytes(q)));
                }
            }
            text.push_str(&format!("  fence slot: {}\n", words.join(" ")));
        }
        // Plausible return addresses on the stack (inside the title image, where its code lives).
        let mut rsp = c.Rsp as usize;
        let mut q = [0u8; 8];
        let mut chain = Vec::new();
        for i in 0..256usize {
            let a = rsp.wrapping_add(i * 8);
            if !fault::read(a, &mut q) {
                break;
            }
            let v = u64::from_le_bytes(q) as usize;
            if (0x14000_1000..0x145f4_1000).contains(&v) {
                chain.push(format!("+{:#x}:{v:#x}", i * 8));
            }
        }
        text.push_str(&format!("  stack code-ish: {}\n", chain.join(" ")));
    }
    let code_bytes = instruction_bytes_in_page(info.at);
    text.push_str("code ");
    if code_bytes.is_empty() {
        text.push_str("<unreadable>");
    } else {
        for (i, b) in code_bytes.iter().enumerate() {
            if i > 0 {
                text.push(' ');
            }
            text.push_str(&format!("{b:02x}"));
        }
    }
    text.push('\n');
    let mut rsp = c.Rsp as usize;
    let mut row = [0u8; STACK_ROW_BYTES];
    let mut offset = 0usize;
    while offset < STACK_DUMP_BYTES {
        let Some(addr) = rsp.checked_add(offset) else { break };
        if !fault::read(addr, &mut row) {
            break;
        }
        text.push_str(&format!("stack {addr:#018x}: "));
        for b in row {
            text.push_str(&format!("{b:02x}"));
        }
        text.push('\n');
        offset += STACK_ROW_BYTES;
    }
    text.push_str(&format!(
        "faulting code: {}\n",
        describe_address(info.at)
    ));
    {
        use windows_sys::Win32::Foundation::HMODULE;
        use windows_sys::Win32::System::LibraryLoader::{
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            GetModuleHandleExW,
        };
        let mut module: HMODULE = std::ptr::null_mut();
        // SAFETY: `info.at` is the faulting code address; the module handle is only read.
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                info.at as *const u16,
                &mut module,
            )
        };
        if ok != 0 && !module.is_null() {
            text.push_str(&format!(
                "faulting module: base={:#x} rva={:#x}\n",
                module as usize,
                info.at - module as usize
            ));
        }
    }
    text.push_str(&format!(
        "fault address: {}\n",
        describe_address(info.address)
    ));
    text.push_str("--- end crash dump ---\n");
    let _ = std::io::stderr().write_all(text.as_bytes());
    if let Some(path) = LOG_PATH.get()
        && let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path)
    {
        let _ = file.write_all(text.as_bytes());
    }
    rsp = 0;
    let _ = rsp;
    if breakpoint {
        // The title's asserts are `int3` inside non-fatal checks followed by cleanup: step over
        // the byte and let the title carry on instead of treating the breakpoint as fatal.
        ctx.set_rip(info.at + 1);
        return true;
    }
    false
}

/// Windows has no `/proc/self/coredump_filter`.
pub fn leave_shared_memory_out_of_cores() -> Result<(), String> {
    Ok(())
}
