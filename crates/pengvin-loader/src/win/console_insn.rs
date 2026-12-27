//! Xbox "console instructions" (`clwb` and the like) are one of the Linux loader's emulated
//! exception cases; on Windows the CPU executes `clwb` natively (or the instruction is not
//! used), so there is nothing to patch.

/// Patches console-only instructions in `[at, at + len)`; on Windows nothing is patched.
///
/// # Safety
/// The range is only read as code bytes; any write would be guarded by `title_read`.
pub unsafe fn patch_leaf_clwb(_at: usize, _len: usize) -> usize {
    0
}

#[allow(dead_code)]
pub(crate) fn install() -> anyhow::Result<()> {
    Ok(())
}

/// Walks an image's executable sections looking for console-only instructions; on Windows there
/// is nothing to patch.
///
/// # Safety
/// The image at `_base` is mapped for `_info.size_of_image` bytes.
pub(crate) unsafe fn patch_image(_base: usize, _info: &pengvin_pe::ImageInfo) {}
