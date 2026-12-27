//! CPU topology on Windows, from `GetLogicalProcessorInformationEx`: cores and SMT siblings,
//! L3 cache domains (CCDs), and hybrid performance/efficiency classes. Placement logic is the
//! same as the Linux side.

use std::fmt;
use std::path::Path;

use windows_sys::Win32::System::SystemInformation::{
    CACHE_RELATIONSHIP, GetLogicalProcessorInformationEx, RelationCache, RelationProcessorCore,
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, CacheUnified,
};

pub const MAX_CPUS: usize = 1024;
pub const MIN_TITLE_CPUS: usize = 8;
pub const MIN_WORKER_CPUS: usize = 2;
pub const IO_MAX: usize = 8;
pub const IO_MIN: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpuSet {
    bits: [u64; MAX_CPUS / 64],
}

impl From<crate::sys::CpuMask> for CpuSet {
    fn from(bits: crate::sys::CpuMask) -> CpuSet {
        CpuSet { bits }
    }
}

impl Default for CpuSet {
    fn default() -> CpuSet {
        CpuSet::new()
    }
}

impl CpuSet {
    pub const fn new() -> CpuSet {
        CpuSet {
            bits: [0; MAX_CPUS / 64],
        }
    }

    pub fn insert(&mut self, cpu: usize) {
        if cpu < MAX_CPUS {
            self.bits[cpu / 64] |= 1 << (cpu % 64);
        }
    }

    pub fn contains(&self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.bits[cpu / 64] >> (cpu % 64) & 1 != 0
    }

    pub fn len(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&w| w == 0)
    }

    pub fn first(&self) -> Option<usize> {
        self.iter().next()
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..MAX_CPUS).filter(|&c| self.contains(c))
    }

    pub fn and(&self, other: &CpuSet) -> CpuSet {
        let mut out = *self;
        for (a, b) in out.bits.iter_mut().zip(other.bits) {
            *a &= b;
        }
        out
    }

    pub fn or(&self, other: &CpuSet) -> CpuSet {
        let mut out = *self;
        for (a, b) in out.bits.iter_mut().zip(other.bits) {
            *a |= b;
        }
        out
    }

    pub fn without(&self, other: &CpuSet) -> CpuSet {
        let mut out = *self;
        for (a, b) in out.bits.iter_mut().zip(other.bits) {
            *a &= !b;
        }
        out
    }

    pub fn parse_list(text: &str) -> Option<CpuSet> {
        let mut set = CpuSet::new();
        let text = text.trim();
        if text.is_empty() {
            return Some(set);
        }
        for part in text.split(',') {
            let (lo, hi) = match part.split_once('-') {
                Some((lo, hi)) => (lo.trim().parse::<usize>().ok()?, hi.trim().parse::<usize>().ok()?),
                None => {
                    let n = part.trim().parse::<usize>().ok()?;
                    (n, n)
                }
            };
            if lo > hi || hi >= MAX_CPUS {
                return None;
            }
            (lo..=hi).for_each(|c| set.insert(c));
        }
        Some(set)
    }
}

impl FromIterator<usize> for CpuSet {
    fn from_iter<I: IntoIterator<Item = usize>>(iter: I) -> CpuSet {
        let mut set = CpuSet::new();
        iter.into_iter().for_each(|c| set.insert(c));
        set
    }
}

impl fmt::Display for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut cpus = self.iter().peekable();
        while let Some(lo) = cpus.next() {
            let mut hi = lo;
            while cpus.peek() == Some(&(hi + 1)) {
                hi = cpus.next().unwrap_or(hi);
            }
            if !first {
                f.write_str(",")?;
            }
            first = false;
            if lo == hi {
                write!(f, "{lo}")?;
            } else {
                write!(f, "{lo}-{hi}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CpuSet({self})")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Only,
    Performance,
    Efficiency,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cpu {
    pub id: usize,
    pub siblings: CpuSet,
    pub core_id: Option<u32>,
    pub cluster_id: Option<i64>,
    pub l3: Option<usize>,
    pub kind: Kind,
    pub base_khz: Option<u64>,
    pub highest_perf: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3 {
    pub cpus: CpuSet,
    pub size: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Topology {
    pub cpus: Vec<Cpu>,
    pub l3: Vec<L3>,
}

impl Topology {
    pub fn online(&self) -> CpuSet {
        self.cpus.iter().map(|c| c.id).collect()
    }

    pub fn cores_in(&self, set: &CpuSet) -> usize {
        self.cores(set).len()
    }

    pub fn cores(&self, set: &CpuSet) -> Vec<CpuSet> {
        let mut cores: Vec<_> = self
            .cpus
            .iter()
            .filter_map(|cpu| {
                let core = cpu.siblings.and(set);
                (core.first() == Some(cpu.id)).then_some((cpu.highest_perf, core))
            })
            .collect();
        cores.sort_by_key(|&(perf, _)| std::cmp::Reverse(perf));
        cores.into_iter().map(|(_, core)| core).collect()
    }

    fn of_kind(&self, kind: Kind) -> CpuSet {
        self.cpus.iter().filter(|c| c.kind == kind).map(|c| c.id).collect()
    }
}

fn query(relation: i32) -> Vec<u64> {
    let mut len = 0u32;
    // SAFETY: a size query with a null buffer.
    unsafe { GetLogicalProcessorInformationEx(relation, std::ptr::null_mut(), &mut len) };
    if len == 0 {
        return Vec::new();
    }
    let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: the buffer has at least `len` bytes and is 8-byte aligned.
    let ok = unsafe {
        GetLogicalProcessorInformationEx(relation, buffer.as_mut_ptr().cast(), &mut len)
    };
    if ok == 0 {
        return Vec::new();
    }
    buffer.truncate((len as usize).div_ceil(8));
    buffer
}

fn mask_cpus(mask: usize) -> CpuSet {
    let mut set = CpuSet::new();
    for bit in 0..64 {
        if mask >> bit & 1 != 0 {
            set.insert(bit);
        }
    }
    set
}

fn group_mask_cpus(entry: &SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, cache: bool) -> CpuSet {
    if cache {
        // SAFETY: the union members are selected by the entry's relationship.
        let mask = unsafe {
            let c = &entry.Anonymous.Cache;
            c.Anonymous.GroupMask.Mask
        };
        mask_cpus(mask)
    } else {
        // SAFETY: as above.
        let p = unsafe { &entry.Anonymous.Processor };
        mask_cpus(p.GroupMask[0].Mask)
    }
}

/// Reads the machine's topology from Windows; `_root` is ignored (kept for API parity).
pub fn read(_root: &Path) -> Topology {
    let mut topology = Topology::default();
    let mut per_core: Vec<(CpuSet, u8)> = Vec::new();
    let raw = query(RelationProcessorCore);
    let mut offset = 0usize;
    while offset + 8 <= raw.len() * 8 {
        let entry = unsafe { &*((raw.as_ptr() as *const u8).add(offset) as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) };
        if entry.Size as usize == 0 || offset + entry.Size as usize > raw.len() * 8 {
            break;
        }
        if entry.Relationship == RelationProcessorCore {
            // SAFETY: relationship says Processor.
            let p = unsafe { &entry.Anonymous.Processor };
            per_core.push((group_mask_cpus(entry, false), p.EfficiencyClass));
        }
        offset += entry.Size as usize;
    }
    let mut cores: Vec<(CpuSet, u8)> = Vec::new();
    for (siblings, class) in per_core {
        if let Some(existing) = cores.iter_mut().find(|(s, _)| *s == siblings) {
            existing.1 = existing.1.min(class);
        } else {
            cores.push((siblings, class));
        }
    }
    let hybrid = cores.iter().any(|(_, class)| *class > 0) && cores.iter().any(|(_, class)| *class == 0);
    for (id, (siblings, class)) in cores.iter().enumerate() {
        let kind = if hybrid {
            if *class == 0 { Kind::Performance } else { Kind::Efficiency }
        } else {
            Kind::Only
        };
        for cpu in siblings.iter() {
            topology.cpus.push(Cpu {
                id: cpu,
                siblings: *siblings,
                core_id: Some(id as u32),
                cluster_id: None,
                l3: None,
                kind,
                base_khz: None,
                highest_perf: None,
            });
        }
    }
    topology.cpus.sort_by_key(|c| c.id);
    let raw = query(RelationCache);
    let mut offset = 0usize;
    while offset + 8 <= raw.len() * 8 {
        let entry = unsafe { &*((raw.as_ptr() as *const u8).add(offset) as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) };
        if entry.Size as usize == 0 || offset + entry.Size as usize > raw.len() * 8 {
            break;
        }
        if entry.Relationship == RelationCache {
            // SAFETY: relationship says Cache.
            let cache: &CACHE_RELATIONSHIP = unsafe { &entry.Anonymous.Cache };
            if cache.Level == 3 && cache.Type == CacheUnified {
                let cpus = group_mask_cpus(entry, true);
                if !cpus.is_empty() {
                    let index = match topology.l3.iter().position(|d| d.cpus == cpus) {
                        Some(i) => i,
                        None => {
                            topology.l3.push(L3 {
                                cpus,
                                size: u64::from(cache.CacheSize),
                            });
                            topology.l3.len() - 1
                        }
                    };
                    for cpu in &mut topology.cpus {
                        if cpus.contains(cpu.id) {
                            cpu.l3 = Some(index);
                        }
                    }
                }
            }
        }
        offset += entry.Size as usize;
    }
    topology
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Domains { sim: usize, render: usize },
    Domain(usize),
    PerformanceCores,
    OneDomain,
    TooSmall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub sim: CpuSet,
    pub render: CpuSet,
    pub workers: CpuSet,
    pub io_workers: usize,
    pub why: Why,
}

impl Placement {
    pub fn partitioned(&self) -> bool {
        self.sim != self.workers
    }

    pub fn all(&self) -> CpuSet {
        self.sim.or(&self.render).or(&self.workers)
    }
}

fn io_count(topology: &Topology, set: &CpuSet) -> usize {
    topology.cores_in(set).clamp(1, IO_MAX).max(IO_MIN.min(set.len()))
}

pub fn place(topology: &Topology, allowed: &CpuSet) -> Placement {
    let online = topology.online();
    let usable = match online.and(allowed) {
        none if none.is_empty() => online,
        some => some,
    };
    let whole = |why| Placement {
        sim: usable,
        render: usable,
        workers: usable,
        io_workers: io_count(topology, &usable),
        why,
    };
    let mut domains: Vec<(usize, CpuSet)> = Vec::new();
    for (i, d) in topology.l3.iter().enumerate() {
        let cpus = d.cpus.and(&usable);
        if !cpus.is_empty() && !domains.iter().any(|(_, c)| *c == cpus) {
            domains.push((i, cpus));
        }
    }
    if domains.len() >= 2 {
        let Some((sim_at, sim)) = largest(topology, &domains, None) else {
            return whole(Why::TooSmall);
        };
        let rest = usable.without(&sim);
        if rest.len() < MIN_WORKER_CPUS {
            return whole(Why::TooSmall);
        }
        let Some((render_at, render)) = largest(topology, &domains, Some(sim_at)) else {
            return Placement {
                sim,
                render: sim,
                workers: rest,
                io_workers: io_count(topology, &rest),
                why: Why::Domain(sim_at),
            };
        };
        let workers = match rest.without(&render) {
            apart if apart.len() >= MIN_WORKER_CPUS => apart,
            _ => rest,
        };
        return Placement {
            sim,
            render,
            workers,
            io_workers: io_count(topology, &workers),
            why: Why::Domains {
                sim: sim_at,
                render: render_at,
            },
        };
    }
    let performance = topology.of_kind(Kind::Performance).and(&usable);
    let efficiency = topology.of_kind(Kind::Efficiency).and(&usable);
    if !performance.is_empty() && !efficiency.is_empty() {
        if efficiency.len() < MIN_WORKER_CPUS {
            return whole(Why::TooSmall);
        }
        return Placement {
            sim: usable,
            render: usable,
            workers: efficiency,
            io_workers: io_count(topology, &efficiency),
            why: Why::PerformanceCores,
        };
    }
    whole(Why::OneDomain)
}

fn largest(
    topology: &Topology,
    domains: &[(usize, CpuSet)],
    besides: Option<usize>,
) -> Option<(usize, CpuSet)> {
    domains
        .iter()
        .filter(|(i, cpus)| Some(*i) != besides && cpus.len() >= MIN_TITLE_CPUS)
        .max_by_key(|(i, cpus)| {
            (
                topology.l3[*i].size,
                cpus.len(),
                std::cmp::Reverse(cpus.first()),
            )
        })
        .copied()
}

pub fn allowed() -> CpuSet {
    crate::sys::affinity(0).map_or_else(|_| CpuSet::new(), CpuSet::from)
}

pub fn pin(tid: i32, cpus: &CpuSet) -> std::io::Result<()> {
    crate::sys::set_affinity(tid, &cpus.bits)
}

pub fn pin_current(cpus: &CpuSet) -> std::io::Result<()> {
    pin(0, cpus)
}

pub fn unpin_current() -> std::io::Result<()> {
    pin_current(&host().1.all())
}

/// Windows has no Linux cgroup CPU weight; the title runs at normal priority.
pub fn title_weight() -> Option<u32> {
    None
}

pub fn host() -> &'static (Topology, Placement) {
    static HOST: std::sync::OnceLock<(Topology, Placement)> = std::sync::OnceLock::new();
    HOST.get_or_init(|| {
        let topology = read(Path::new(""));
        let placement = place(&topology, &allowed());
        (topology, placement)
    })
}


