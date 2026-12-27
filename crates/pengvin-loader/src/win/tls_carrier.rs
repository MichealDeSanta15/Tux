//! A small prebuilt DLL with a large static TLS variable, used as a carrier: Windows' loader
//! gives it a TLS slot and a per-thread block (the template bytes in `tls_carrier.bin`), and the
//! copy loaded here has those template bytes replaced by the mapped image's own TLS template.
//! The index the loader assigns is written into the image's `AddressOfIndex`, so its
//! `gs:[0x58]` TLS accesses land in a block Windows prepares for every thread.

/// A real MSVC-built DLL whose `pengvin_tls_template` TLS variable gives it a 128 KiB block.
/// Built from `tls_carrier.c` next to this file with
/// `cl /nologo /LD /O1 /GS- tls_carrier.c /Fe:tls_carrier.dll` (then copied to `tls_carrier.bin`).
const CARRIER: &[u8] = include_bytes!("tls_carrier.bin");

fn rd16(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn rd32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn rd64(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) / align * align
}

/// Where the carrier's TLS template lives in its file, and how big it is.
struct Layout {
    template_file: usize,
    template_len: usize,
    index_rva: u32,
}

fn layout(bytes: &[u8]) -> Option<Layout> {
    let e_lfanew = rd32(bytes, 0x3c)? as usize;
    let nsec = rd16(bytes, e_lfanew + 6)? as usize;
    let optsz = rd16(bytes, e_lfanew + 20)? as usize;
    let opt = e_lfanew + 24;
    let image_base = rd64(bytes, opt + 24)?;
    let dirs = opt + if rd16(bytes, opt)? == 0x20b { 112 } else { 96 };
    let tls_rva = rd32(bytes, dirs + 9 * 8)? as usize;
    let secoff = opt + optsz;
    let mut secs = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let at = secoff + i * 40;
        let vsize = rd32(bytes, at + 8)? as usize;
        let vaddr = rd32(bytes, at + 12)? as usize;
        let rawsize = rd32(bytes, at + 16)? as usize;
        let rawptr = rd32(bytes, at + 20)? as usize;
        secs.push((vaddr, vsize, rawptr, rawsize));
    }
    let rva_to_file = |rva: usize| -> Option<usize> {
        secs.iter().find_map(|&(vaddr, vsize, rawptr, rawsize)| {
            let size = vsize.max(rawsize);
            (rva >= vaddr && rva < vaddr + size).then(|| rawptr + (rva - vaddr))
        })
    };
    let tls_file = rva_to_file(tls_rva)?;
    let start = rd64(bytes, tls_file)?;
    let end = rd64(bytes, tls_file + 8)?;
    let index_va = rd64(bytes, tls_file + 16)?;
    if start < image_base || end < start {
        return None;
    }
    let template_rva = (start - image_base) as usize;
    let index_rva = u32::try_from(index_va.checked_sub(image_base)?).ok()?;
    Some(Layout {
        template_file: rva_to_file(template_rva)?,
        template_len: (end - start) as usize,
        index_rva,
    })
}

/// Loads a copy of the carrier whose TLS template is `template` (plus `zero_fill` zero bytes
/// after it), and answers the TLS index Windows gave it.
pub(super) fn load(template: &[u8], zero_fill: u32, tag: &str) -> Result<u32, String> {
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryExW;
    let bytes = CARRIER;
    let found = layout(bytes).ok_or_else(|| "carrier: malformed TLS layout".to_owned())?;
    let total = template.len() + zero_fill as usize;
    if total > found.template_len {
        return Err(format!(
            "carrier: TLS template of {total} bytes does not fit in {}",
            found.template_len
        ));
    }
    let mut image = bytes.to_vec();
    image[found.template_file..found.template_file + found.template_len].fill(0);
    image[found.template_file..found.template_file + template.len()].copy_from_slice(template);
    let name = format!("pengvin-tls-{}-{tag}.dll", std::process::id());
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, &image).map_err(|why| format!("carrier {}: {why}", path.display()))?;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: a NUL-terminated wide path; the standard loader flags.
    let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if module.is_null() {
        return Err(format!(
            "carrier {}: LoadLibraryExW failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the index variable lies inside the loaded carrier image.
    let index = unsafe { *((module as usize + found.index_rva as usize) as *const u32) };
    if index == u32::MAX {
        return Err(format!("carrier {}: the loader wrote no TLS index", path.display()));
    }
    let _ = align_up;
    Ok(index)
}

use std::os::windows::ffi::OsStrExt;
