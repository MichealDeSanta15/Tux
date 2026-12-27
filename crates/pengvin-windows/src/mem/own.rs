//! Copies of our own memory that stop at the first byte they cannot copy instead of faulting.

use super::PAGE;
use crate::{fault, sys};

/// Copies our own memory at `at` into `into`, up to the first page that is not readable. Says how
/// many bytes it copied.
pub fn copy_from(at: usize, into: &mut [u8]) -> usize {
    let mut done = 0;
    while done < into.len() {
        let cur = at.wrapping_add(done);
        let n = (PAGE - cur % PAGE).min(into.len() - done);
        let out = &mut into[done..done + n];
        match sys::read_own(cur, out) {
            Ok(got) if got == n => done += n,
            Ok(got) => {
                done += got;
                break;
            }
            Err(_) => {
                if fault::read(cur, out) {
                    done += n;
                } else {
                    break;
                }
            }
        }
    }
    done
}

/// Copies `bytes` to our own memory at `at`, up to the first page that is not writable. Says how
/// many bytes it copied.
///
/// # Safety
/// What is there holds no Rust object, nor bytes any live reference covers.
pub unsafe fn copy_to(at: usize, bytes: &[u8]) -> usize {
    let mut done = 0;
    while done < bytes.len() {
        let cur = at.wrapping_add(done);
        let n = (PAGE - cur % PAGE).min(bytes.len() - done);
        // SAFETY: the caller vouches for the destination; the guarded write stops on a fault.
        if unsafe { fault::write(cur, &bytes[done..done + n]) } {
            done += n;
        } else {
            break;
        }
    }
    done
}
