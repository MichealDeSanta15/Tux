//! Stack walks. On Windows the walk is a plain frame-pointer chain (x64 binaries built with
//! frame pointers); `Foreign` can replace it for a host that knows its own frames.

use std::sync::OnceLock;

pub use super::collect::{RBP, RSP, Registers};

pub trait Stack {
    fn read(&self, at: u64) -> Option<u64>;
}

pub struct Copied<'a> {
    pub base: u64,
    pub bytes: &'a [u8],
}

impl Stack for Copied<'_> {
    fn read(&self, at: u64) -> Option<u64> {
        let at = usize::try_from(at.checked_sub(self.base)?).ok()?;
        let word = self.bytes.get(at..at.checked_add(8)?)?;
        Some(u64::from_le_bytes(word.try_into().ok()?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Stepped,
    NotMine,
    End(&'static str),
}

pub struct Foreign {
    pub step: fn(&mut Registers, &dyn Stack) -> Step,
    pub name: fn(u64) -> Option<String>,
}

static FOREIGN: OnceLock<&'static Foreign> = OnceLock::new();

pub fn set_foreign(foreign: &'static Foreign) {
    let _ = FOREIGN.set(foreign);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    Registers,
    Cfi,
    Foreign,
    FramePointer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub pc: u64,
    pub how: How,
}

#[derive(Debug)]
pub struct Walk {
    pub frames: Vec<Frame>,
    pub end: Option<&'static str>,
}

const FRAMES: usize = 64;

struct Object {
    name: String,
    bias: u64,
    loads: Vec<(u64, u64)>,
}

/// The loaded modules of this process (address ranges from the loader's module list).
pub struct Objects(Vec<Object>);

impl Objects {
    pub fn load() -> Self {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
        let mut out = Vec::new();
        // The main executable; its loaded range is taken from the PE headers.
        // SAFETY: null asks for the main module.
        let module = unsafe { GetModuleHandleW(std::ptr::null()) };
        if !module.is_null() {
            let mut name = [0u16; 512];
            // SAFETY: valid buffer and handle.
            let len = unsafe { GetModuleFileNameW(module, name.as_mut_ptr(), name.len() as u32) };
            let text = String::from_utf16_lossy(&name[..len as usize]);
            let base = module as usize;
            let mut size = 0usize;
            // SAFETY: the module starts with a DOS header and an NT header.
            unsafe {
                let dos = base as *const u8;
                if *(dos.add(0x3c) as *const u32) as usize + 0x60 <= 0x1000 {
                    let nt = dos.add(*(dos.add(0x3c) as *const u32) as usize);
                    size = *(nt.add(0x50) as *const u32) as usize;
                }
            }
            let span = size.max(0x1000);
            let (base, span) = (base as u64, span as u64);
            out.push(Object {
                name: text,
                bias: base,
                loads: vec![(base, base + span)],
            });
        }
        Self(out)
    }

    fn at(&self, pc: u64) -> Option<&Object> {
        self.0.iter().find(|o| o.loads.iter().any(|&(s, e)| s <= pc && pc < e))
    }

    pub fn name(&self, pc: u64, lookup: u64) -> String {
        if let Some(name) = FOREIGN.get().and_then(|f| (f.name)(pc)) {
            return name;
        }
        let Some(object) = self.at(lookup) else {
            return format!("{pc:#x}");
        };
        format!("{}+{:#x}", object.name, pc.saturating_sub(object.bias))
    }
}

pub fn walk(mut regs: Registers, stack: &dyn Stack, objects: &Objects) -> Walk {
    let mut frames = vec![Frame {
        pc: regs.rip,
        how: How::Registers,
    }];
    let mut end = None;
    let foreign = FOREIGN.get().copied();
    while frames.len() < FRAMES {
        if let Some(foreign) = foreign {
            match (foreign.step)(&mut regs, stack) {
                Step::Stepped => {
                    frames.push(Frame {
                        pc: regs.rip,
                        how: How::Foreign,
                    });
                    continue;
                }
                Step::End(why) => {
                    end = Some(why);
                    break;
                }
                Step::NotMine => {}
            }
        }
        let rbp = regs.gpr[RBP];
        if rbp == 0 || rbp & 7 != 0 {
            end = Some("frame pointer chain ended");
            break;
        }
        let Some(next) = stack.read(rbp) else {
            end = Some("frame pointer not readable");
            break;
        };
        let Some(return_pc) = stack.read(rbp + 8) else {
            end = Some("return address not readable");
            break;
        };
        if next <= rbp || return_pc < 0x1000 {
            end = Some("frame pointer chain ended");
            break;
        }
        regs.gpr[RBP] = next;
        regs.gpr[RSP] = rbp + 16;
        regs.rip = return_pc;
        let _ = objects;
        frames.push(Frame {
            pc: return_pc,
            how: How::FramePointer,
        });
    }
    if end.is_none() && frames.len() >= FRAMES {
        end = Some("too many frames");
    }
    Walk { frames, end }
}
