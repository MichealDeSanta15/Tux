use std::ops::Range;

#[derive(Clone, Copy, Default, Debug)]
pub struct Large {
    pub made: usize,
    pub refused: usize,
}

/// Windows has no `MADV_COLLAPSE`; large pages are not made here.
pub fn make_large(_range: Range<usize>) -> Large {
    Large::default()
}
