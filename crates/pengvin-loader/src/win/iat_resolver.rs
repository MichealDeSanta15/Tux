//! Import binding for a native Windows host.
//!
//! On Linux every Win32 import is answered by the `pengvin-win32` emulation modules. On Windows
//! the real system DLLs and our shim DLLs answer them, through the OS loader (`GetModuleHandleW` /
//! `LoadLibraryExW` + `GetProcAddress`), after the caller's own resolver chain (HLE and mapped
//! title images) declined. An import nothing answers gets a stub that reports the caller and stops.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::os::raw::c_void as cvoid;
use std::sync::OnceLock;

use anyhow::Result;
use pengvin_pe::ImageInfo;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW,
};

use crate::resolve::{ImportResolver, Provenance, Resolution};

#[path = "path_redir.rs"]
mod path_redir;

#[derive(Debug, Default, Clone)]
pub struct NativeBindReport {
    pub hle: usize,
    pub win32: usize,
    pub missing: Vec<String>,
    pub bound: Vec<(String, String)>,
}

/// # Safety
/// `image_base` is the base of the mapped image `info` describes, with its import table still
/// writable.
pub unsafe fn resolve_imports(
    image_base: *mut u8,
    info: &ImageInfo,
    first: &dyn ImportResolver,
    main: bool,
) -> Result<NativeBindReport> {
    let boundary = if main { pengvin_probe::Boundary::Import } else { pengvin_probe::Boundary::Library };
    let mut resolver = NativeImportResolver::new();
    let mut report = NativeBindReport::default();
    for import_module in info.imports.iter().chain(&info.delay_imports) {
        let dll = import_module.dll.as_str();
        for entry in &import_module.entries {
            let symbol = entry.symbol.to_string();
            let (target_addr, by) = match first.resolve(dll, &entry.symbol) {
                Resolution::Found { address, provenance } => {
                    report.hle += 1;
                    let by = match provenance {
                        Provenance::Title => "title".to_owned(),
                        Provenance::Hle | Provenance::Host => "hle".to_owned(),
                    };
                    (address as *const c_void, by)
                }
                Resolution::Missing => match resolver.resolve(dll, &symbol) {
                    Some((address, by)) => {
                        report.win32 += 1;
                        (address, by)
                    }
                    None => {
                        report.missing.push(format!("{dll}!{symbol}"));
                        (generate_stub(dll, &symbol)?, "missing".to_owned())
                    }
                },
            };
            report.bound.push((format!("{dll}!{symbol}"), by));
            let target_addr = if pengvin_probe::wired() {
                let module = dll.to_ascii_lowercase();
                let name = format!("{}.{symbol}", module.strip_suffix(".dll").unwrap_or(&module));
                pengvin_probe::wrap(boundary, &name, target_addr as usize)
            } else {
                target_addr as usize
            };
            // SAFETY: the slot lies inside the mapped image, which is still writable.
            unsafe { *(image_base.add(entry.iat_slot_rva as usize) as *mut u64) = target_addr as u64 };
        }
    }
    Ok(report)
}

/// Dry-run import coverage across a transitive batch of parsed images before any image is mapped.
pub(crate) fn missing_imports_batch<'a>(
    first: &dyn ImportResolver,
    images: impl IntoIterator<Item = (&'a str, &'a ImageInfo)>,
) -> Vec<(String, Vec<String>)> {
    let mut resolver = NativeImportResolver::new();
    let mut failures = Vec::new();
    for (name, info) in images {
        let missing = missing_imports_with(first, &mut resolver, info);
        if !missing.is_empty() {
            failures.push((name.to_owned(), missing));
        }
    }
    failures
}

fn missing_imports_with(
    first: &dyn ImportResolver,
    resolver: &mut NativeImportResolver,
    info: &ImageInfo,
) -> Vec<String> {
    let mut missing = Vec::new();
    for import_module in info.imports.iter().chain(&info.delay_imports) {
        let dll = import_module.dll.as_str();
        for entry in &import_module.entries {
            let symbol = entry.symbol.to_string();
            let by_first = !matches!(first.resolve(dll, &entry.symbol), Resolution::Missing);
            if !by_first && resolver.resolve(dll, &symbol).is_none() {
                missing.push(format!("{dll}!{symbol}"));
            }
        }
    }
    missing
}

struct NativeImportResolver {
    cache: HashMap<(String, String), (*const c_void, String)>,
}

impl NativeImportResolver {
    fn new() -> Self {
        Self { cache: HashMap::new() }
    }

    fn resolve(&mut self, dll: &str, function: &str) -> Option<(*const c_void, String)> {
        let key = (dll.to_string(), function.to_string());
        if let Some(found) = self.cache.get(&key) {
            return Some(found.clone());
        }
        let address = host_export(dll, function)?;
        let found = (address, format!("host {dll}"));
        self.cache.insert(key, found.clone());
        Some(found)
    }
}

pub fn slice_export(dll: &str, function: &str) -> Option<*const c_void> {
    host_export(dll, function)
}

/// Looks up `dll!function` through the Windows loader: the HLE shims for Xbox-only exports
/// first, then an already-loaded module, then the standard search path (application directory,
/// system directories, current directory, `PATH`). `#N` names an export by ordinal.
fn host_export(dll: &str, function: &str) -> Option<*const c_void> {
    if let Some(address) = pengvin_win32::xaudio2::resolve(dll, function) {
        return Some(address as *const c_void);
    }
    if let Some(address) = path_redir::title_export(dll, function) {
        return Some(address);
    }
    // Title threads must get the title's TLS view (slot 0) and TLS callbacks before their start
    // routine runs, so thread creation goes through the hooked trampoline, not raw kernel32.
    if function == "CreateThread" {
        let dll = dll.to_ascii_lowercase();
        if dll == "kernel32.dll" || dll == "kernelbase.dll" || dll.starts_with("api-ms-win-core-processthreads") {
            return Some(pengvin_win32::thread::CreateThread as *const () as *const c_void);
        }
    }
    let module = load_module(dll)?;
    let proc = if let Some(ordinal) = function.strip_prefix('#').and_then(|n| n.parse::<u16>().ok()) {
        // SAFETY: `module` is a live module handle and the ordinal is the caller's import.
        unsafe { GetProcAddress(module, ordinal as usize as *const u8) }
    } else {
        let name = CString::new(function).ok()?;
        // SAFETY: `module` is a live module handle and `name` is NUL-terminated.
        unsafe { GetProcAddress(module, name.as_ptr().cast()) }
    }?;
    Some(proc as *const c_void)
}

fn load_module(dll: &str) -> Option<*mut c_void> {
    let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: NUL-terminated wide module name.
    let loaded = unsafe { GetModuleHandleW(wide.as_ptr()) };
    if !loaded.is_null() {
        return Some(loaded);
    }
    // SAFETY: NUL-terminated wide module name; no file handle or flags.
    let loaded = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    (!loaded.is_null()).then_some(loaded)
}

fn generate_stub(dll: &str, function: &str) -> Result<*const c_void> {
    let name = CString::new(format!("{dll}!{function}")).unwrap_or_default();
    let name = Box::leak(name.into_boxed_c_str()).as_ptr() as u64;
    let report = report_unresolved as *const () as u64;
    // Win64: rcx = name, rdx = return address (the unresolved call's site), then jump to the
    // reporter. No return address is pushed, so the reporter sees the caller's `[rsp]` as its site.
    let mut code = [0u8; 26];
    code[0..2].copy_from_slice(&[0x48, 0xB9]); // mov rcx, imm64
    code[2..10].copy_from_slice(&name.to_le_bytes());
    code[10..14].copy_from_slice(&[0x48, 0x8B, 0x14, 0x24]); // mov rdx, [rsp]
    code[14..16].copy_from_slice(&[0x48, 0xB8]); // mov rax, imm64
    code[16..24].copy_from_slice(&report.to_le_bytes());
    code[24..26].copy_from_slice(&[0xFF, 0xE0]); // jmp rax
    // One executable page per stub; there are only as many as there are unresolved imports.
    let page = pengvin_linux::mem::code(&code)?;
    Ok(page.as_ptr() as *const c_void)
}

static ON_UNRESOLVED: OnceLock<fn(&str)> = OnceLock::new();

pub fn on_unresolved(tell: fn(&str)) {
    let _ = ON_UNRESOLVED.set(tell);
}

unsafe extern "win64" fn report_unresolved(name: *const c_char, site: usize) -> ! {
    // SAFETY: the stub passes a leaked, NUL-terminated name.
    let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    let line = format!(
        "[import] unresolved {name} called at {} - aborting\n",
        crate::native_loader::place(site)
    );
    crate::seh::fault::signal_write(line.as_bytes());
    if let Some(tell) = ON_UNRESOLVED.get() {
        tell(&name);
    }
    pengvin_linux::sys::abort_now()
}

#[allow(dead_code)]
fn _assert_cvoid(_: *mut cvoid) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_loader_answers_system_imports() {
        assert!(host_export("kernel32.dll", "CreateFileW").is_some());
        assert!(host_export("ntdll.dll", "RtlCaptureContext").is_some());
        assert!(host_export("kernel32.dll", "NoSuchFunctionAnywhere").is_none());
    }
}
