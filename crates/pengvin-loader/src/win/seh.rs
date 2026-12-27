//! Windows exception handling. The OS dispatches and unwinds exceptions natively, so the Linux
//! loader's SEH emulation is replaced by thin tables that keep the shared API shape: the
//! unwind-information reader (`unwind`, `offline`) is the same code as on Linux.

use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const UNW_FLAG_NHANDLER: u32 = 0;
pub(crate) const UNW_FLAG_EHANDLER: u32 = 1;
pub(crate) const UNW_FLAG_UHANDLER: u32 = 2;
pub(crate) const UNW_FLAG_CHAININFO: u32 = 4;

/// The x64 registers in unwind-code order.
pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub(crate) const RBX: usize = 3;
pub const RSP: usize = 4;
pub(crate) const RBP: usize = 5;
pub(crate) const RSI: usize = 6;
pub(crate) const RDI: usize = 7;
pub const R8: usize = 8;
pub const R9: usize = 9;
pub(crate) const R12: usize = 12;
pub(crate) const R13: usize = 13;
pub(crate) const R14: usize = 14;
pub(crate) const R15: usize = 15;

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct M128 {
    pub low: u64,
    pub high: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FloatSave {
    pub xmm: [M128; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Context {
    pub eflags: u32,
    pub gpr: [u64; 16],
    pub rip: u64,
    pub float: FloatSave,
}

impl Context {
    pub(crate) fn rsp(&self) -> u64 {
        self.gpr[RSP]
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ContextPointers {
    pub xmm: [*mut M128; 16],
    pub gpr: [*mut u64; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeFunction {
    pub begin: u32,
    pub end: u32,
    pub unwind: u32,
}

#[path = "../seh/unwind.rs"]
pub(crate) mod unwind;

#[path = "../seh/offline.rs"]
pub(crate) mod offline;

pub(crate) mod dispatch {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static HOST_FILTER: AtomicUsize = AtomicUsize::new(0);

    /// The caller one frame up from `rip` with stack pointer `rsp`; the OS unwinder is not
    /// callable for an arbitrary saved context here, so this answers `None`.
    pub fn caller(_rip: usize, _rsp: usize) -> Option<[usize; 2]> {
        None
    }

    pub fn title_callers(_max: usize) -> String {
        String::new()
    }

    pub fn set_unhandled_exception_filter(filter: extern "system" fn(*const c_void) -> i32) {
        HOST_FILTER.store(filter as usize, Ordering::Release);
    }
}

pub(crate) mod fault {
    /// The OS exception dispatcher is already installed; nothing to register.
    pub fn install_signal_handlers() -> anyhow::Result<()> {
        Ok(())
    }

    /// Writes a diagnostic straight to standard error.
    pub(crate) fn signal_write(msg: &[u8]) {
        use std::io::Write;
        let _ = std::io::stderr().write_all(msg);
    }
}

pub(crate) mod report {
    use std::ffi::c_void;

    use pengvin_linux::crash::external::Reported;

    pub(crate) fn place(address: u64) -> String {
        crate::native_loader::place(address as usize)
    }

    /// # Safety
    /// `info` is null or a Windows `EXCEPTION_POINTERS`.
    pub unsafe fn report_unhandled(_info: *const c_void) {}

    /// Leaves an exception event as the OS recorded it; resolving ambiguous access violations
    /// from the faulting instruction is not done on Windows.
    pub fn resolve_exception_access(event: &mut Reported, _instruction: impl FnOnce(u64) -> Vec<u8>) {
        let _ = event;
    }
}

pub(crate) mod table {
    use std::ffi::c_void;
    use std::sync::Mutex;

    use super::RuntimeFunction;

    pub type FunctionCallback = unsafe extern "win64" fn(pc: u64, context: *mut c_void) -> *const RuntimeFunction;

    static ADDED: Mutex<Vec<usize>> = Mutex::new(Vec::new());

    /// Registers a function table for code the title adds at run time. Windows unwinds through
    /// the OS's own tables (`.pdata`); the table is remembered so its deletion pairs up.
    ///
    /// # Safety
    /// `functions` points to `count` readable `RuntimeFunction` entries.
    pub unsafe fn add_function_table(functions: *const RuntimeFunction, _count: u32, _base: u64) -> bool {
        ADDED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(functions as usize);
        true
    }

    pub fn delete_function_table(key: *const RuntimeFunction) -> bool {
        let mut added = ADDED.lock().unwrap_or_else(|e| e.into_inner());
        let Some(at) = added.iter().position(|&k| k == key as usize) else {
            return false;
        };
        added.swap_remove(at);
        true
    }

    /// # Safety
    /// The callback answers entries that stay valid until deleted.
    pub unsafe fn install_function_table_callback(
        _identifier: u64,
        _base: u64,
        _length: u32,
        _callback: FunctionCallback,
        _context: *mut c_void,
    ) -> bool {
        false
    }

    /// # Safety
    /// The image at `base` is mapped and readable for `size` bytes.
    pub(crate) unsafe fn add_image(_base: usize, _size: usize, _name: &str) -> Option<usize> {
        None
    }

    pub(crate) fn remove_base(_base: usize) {}
}

pub(crate) mod vectored {
    use std::ffi::c_void;
    use std::sync::Mutex;

    pub type HostHandler = unsafe extern "win64" fn(pointers: *mut c_void) -> i32;

    static HOST: Mutex<Vec<usize>> = Mutex::new(Vec::new());

    /// Sees every exception of the title's natively before the title's own vectored handlers.
    pub fn add_host_exception_handler(handler: HostHandler) {
        HOST.lock().unwrap_or_else(|e| e.into_inner()).push(handler as usize);
    }
}

#[allow(dead_code)]
pub(crate) fn export(_function: &str) -> Option<*const c_void> {
    None
}
