//! Dense 2 MiB backing uses Linux udmabuf, memfd seals and `MADV_HUGEPAGE`; Windows has no
//! equivalent path yet, so dense pools are not offered.

use super::{Um, binds};

impl Um {
    pub(super) fn dense_heap(&self, _bytes: u64) -> Option<(binds::Name, usize)> {
        None
    }

    pub(super) fn dense_named_pool(&self, _bytes: u64, _phase: u64) -> Option<(binds::Name, usize)> {
        None
    }
}
