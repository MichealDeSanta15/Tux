//! Reader for a title's `shaders.rpf`: the shipped pipeline database and the shader containers
//! packed in the same archive.
//!
//! Extracted from `pengvin-gpu/src/d3d12x/shipped.rs` (same licence: GPL-3.0-or-later) so tools
//! that never open a GPU — the offline probe among them — can read the database without the
//! Vulkan or Linux host crates. The `object_store` page index and the effect-bank pass tables
//! stay behind in `pengvin-gpu`; this file reads the whole database into memory, which is how
//! `Shipped::open` parses it anyway.

use std::{collections::HashMap, fs, io, path::Path};

pub const MAGIC: &[u8; 4] = b"PS\0\x09";
const HEADER: usize = 0x80;
const GRAPHICS_ENTRY: usize = 0x70;
const COMPUTE_ENTRY: usize = 0x18;
const STAGE_PAIRS: usize = 7;
const FIRST_ALIGN: usize = 4096;
const NEXT_ALIGN: usize = 16;
const CHUNK: usize = 64 << 10;
const ABSENT: u32 = u32::MAX;
pub const CONTAINER: [u8; 4] = [0xe7, 0xdc, 0x0d, 0x00];
const SOURCE_HASH: usize = 28;

pub struct Shipped {
    data: Vec<u8>,
    total: usize,
    graphics: usize,
    compute: usize,
    data_table: usize,
    code_table: usize,
    data_section: usize,
    code_section: usize,
    blobs: usize,
    codes: usize,
}

pub struct Graphics<'a> {
    pub header: &'a [u8],
    pub targets: &'a [u8],
    pub pixel: Option<(&'a [u8], &'a [u8])>,
    pub vertex: Option<(&'a [u8], &'a [u8])>,
    pub primitive: Option<(&'a [u8], &'a [u8])>,
    pub other_stages: bool,
}

pub struct Compute<'a> {
    pub packet: &'a [u8],
    pub hash: &'a [u8],
    pub code: &'a [u8],
    pub meta: &'a [u8],
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

impl Shipped {
    /// Opens `game/shaders.rpf`, finds its pipeline database and inflates it.
    pub fn open(game: &Path) -> Result<Self, String> {
        let path = game.join("shaders.rpf");
        let archive = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let start = find(&archive).ok_or_else(|| format!("{}: no pipeline database", path.display()))?;
        let size = decoded_size(&archive[start..])?;
        let data = inflate(size, start, |at, out| block(archive.get(at..).unwrap_or(&[]), at, out))?;
        drop(archive);
        Self::parse(data)
    }

    /// Parses a database already inflated from its stream (as `open` does).
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        let db = Self::tables(data.len(), data)?;
        for k in 0..db.blobs {
            db.blob(k as u32)?;
        }
        for k in 0..db.codes {
            db.code(k as u32)?;
        }
        Ok(db)
    }

    fn tables(total: usize, data: Vec<u8>) -> Result<Self, String> {
        if data.len() < HEADER || &data[..4] != MAGIC {
            return Err("pipeline database: unknown header".into());
        }
        let n = |at: usize| u32_at(&data, at) as usize;
        let (graphics, compute, blobs, codes, data_size, code_size) =
            (n(0x50), n(0x54), n(0x58), n(0x5c), n(0x60), n(0x64));
        let data_table = HEADER + graphics * GRAPHICS_ENTRY + compute * COMPUTE_ENTRY;
        let code_table = data_table + 8 * blobs;
        let data_section = code_table + 8 * codes;
        let code_section = data_section + data_size;
        if code_section + code_size != total || data_section > data.len() {
            return Err(format!(
                "pipeline database: its tables end at {:#x}, the data at {:#x}",
                code_section + code_size,
                total
            ));
        }
        Ok(Self {
            data,
            total,
            graphics,
            compute,
            data_table,
            code_table,
            data_section,
            code_section,
            blobs,
            codes,
        })
    }

    pub fn graphics_count(&self) -> usize {
        self.graphics
    }

    pub fn compute_count(&self) -> usize {
        self.compute
    }

    /// Size in bytes of the inflated database.
    pub fn byte_len(&self) -> usize {
        self.total
    }

    /// Number of blob and code entries the tables describe.
    pub fn entry_counts(&self) -> (usize, usize) {
        (self.blobs, self.codes)
    }

    fn table(&self, table: usize, section: usize, end: usize, count: usize, k: u32) -> Result<&[u8], String> {
        let k = k as usize;
        if k >= count {
            return Err(format!("pipeline database: blob {k} of {count}"));
        }
        let at = table + 8 * k;
        let (offset, size) = (u32_at(&self.data, at) as usize, u32_at(&self.data, at + 4) as usize);
        let (from, to) = (section + offset, section + offset + size);
        if to > end {
            return Err(format!("pipeline database: blob {k} past its section"));
        }
        Ok(&self.data[from..to])
    }

    fn blob(&self, k: u32) -> Result<&[u8], String> {
        self.table(self.data_table, self.data_section, self.code_section, self.blobs, k)
    }

    fn code(&self, k: u32) -> Result<&[u8], String> {
        self.table(self.code_table, self.code_section, self.total, self.codes, k)
    }

    pub fn graphics(&self, k: usize) -> Result<Graphics<'_>, String> {
        if k >= self.graphics {
            return Err(format!("pipeline database: graphics entry {k} of {}", self.graphics));
        }
        let e = &self.data[HEADER + GRAPHICS_ENTRY * k..HEADER + GRAPHICS_ENTRY * (k + 1)];
        let pair = |j: usize| -> Result<Option<(&[u8], &[u8])>, String> {
            let (code, blob) = (u32_at(e, 0x38 + 8 * j), u32_at(e, 0x3c + 8 * j));
            match (code, blob) {
                (ABSENT, ABSENT) => Ok(None),
                (ABSENT, _) | (_, ABSENT) => Err(format!("pipeline database: graphics entry {k} has half a stage")),
                _ => Ok(Some((self.code(code)?, self.blob(blob)?))),
            }
        };
        let mut other_stages = false;
        for j in 3..STAGE_PAIRS {
            other_stages |= pair(j)?.is_some();
        }
        Ok(Graphics {
            header: self.blob(u32_at(e, 8))?,
            targets: self.blob(u32_at(e, 12))?,
            pixel: pair(0)?,
            vertex: pair(1)?,
            primitive: pair(2)?,
            other_stages,
        })
    }

    /// The metadata blob of every stage present in graphics entry `k`, in stream-slot order
    /// (0 vertex, 1 pixel, 2 primitive, then hull/domain/geometry).
    pub fn graphics_stage_metas(&self, k: usize) -> Result<Vec<&[u8]>, String> {
        if k >= self.graphics {
            return Err(format!("pipeline database: graphics entry {k} of {}", self.graphics));
        }
        let e = &self.data[HEADER + GRAPHICS_ENTRY * k..HEADER + GRAPHICS_ENTRY * (k + 1)];
        let mut metas = Vec::new();
        for j in 0..STAGE_PAIRS {
            match (u32_at(e, 0x38 + 8 * j), u32_at(e, 0x3c + 8 * j)) {
                (ABSENT, ABSENT) => {}
                (ABSENT, _) | (_, ABSENT) => return Err(format!("pipeline database: graphics entry {k} has half a stage")),
                (_, blob) => metas.push(self.blob(blob)?),
            }
        }
        Ok(metas)
    }

    /// The render-state header of graphics entry `k`, and whether it has a mesh (primitive) stage.
    pub fn graphics_render_state_header(&self, k: usize) -> Result<(&[u8], bool), String> {
        if k >= self.graphics {
            return Err(format!("pipeline database: graphics entry {k} of {}", self.graphics));
        }
        let e = &self.data[HEADER + GRAPHICS_ENTRY * k..HEADER + GRAPHICS_ENTRY * (k + 1)];
        let (code, blob) = (u32_at(e, 0x38 + 8 * 2), u32_at(e, 0x3c + 8 * 2));
        let primitive = match (code, blob) {
            (ABSENT, ABSENT) => false,
            (ABSENT, _) | (_, ABSENT) => {
                return Err(format!("pipeline database: graphics entry {k} has half a primitive stage"));
            }
            _ => true,
        };
        Ok((self.blob(u32_at(e, 8))?, primitive))
    }

    pub fn compute(&self, k: usize) -> Result<Compute<'_>, String> {
        if k >= self.compute {
            return Err(format!("pipeline database: compute entry {k} of {}", self.compute));
        }
        let at = HEADER + GRAPHICS_ENTRY * self.graphics + COMPUTE_ENTRY * k;
        let e = &self.data[at..at + COMPUTE_ENTRY];
        Ok(Compute {
            packet: self.blob(u32_at(e, 8))?,
            hash: self.blob(u32_at(e, 12))?,
            code: self.code(u32_at(e, 16))?,
            meta: self.blob(u32_at(e, 20))?,
        })
    }
}

impl Graphics<'_> {
    /// The vertex stage's code and metadata; `None` for a mesh entry, whose vertex stage is `primitive`.
    pub fn vertex_stage(&self) -> Option<(&[u8], &[u8])> {
        if self.primitive.is_some() { None } else { self.vertex }
    }

    pub fn source(&self) -> [u8; 32] {
        graphics_source(self.header, self.targets, self.pixel, self.vertex_stage(), self.primitive)
    }
}

impl Compute<'_> {
    pub fn source(&self) -> [u8; 32] {
        compute_source(self.packet, self.hash, self.code, self.meta)
    }
}

fn feed(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn graphics_source(header: &[u8], targets: &[u8], pixel: Option<(&[u8], &[u8])>, vertex: Option<(&[u8], &[u8])>, primitive: Option<(&[u8], &[u8])>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"graphics");
    feed(&mut h, header);
    feed(&mut h, targets);
    for piece in [pixel, vertex, primitive] {
        match piece {
            Some((code, data)) => {
                h.update(&[1]);
                feed(&mut h, code);
                feed(&mut h, data);
            }
            None => {
                h.update(&[0]);
            }
        }
    }
    *h.finalize().as_bytes()
}

fn compute_source(packet: &[u8], hash: &[u8], code: &[u8], meta: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"compute");
    for piece in [packet, hash, code, meta] {
        feed(&mut h, piece);
    }
    *h.finalize().as_bytes()
}

/// The source hash a stage's metadata blob ends with, which names its shader container.
pub fn source_hash(meta: &[u8]) -> Option<[u8; 16]> {
    let at = meta.len().checked_sub(SOURCE_HASH)?;
    meta[at..at + 16].try_into().ok()
}

fn container_name(archive: &[u8], tag: usize) -> Option<(usize, &str)> {
    let end = tag.checked_sub(1)?;
    if archive[end] != 0 {
        return None;
    }
    let named = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b':';
    let mut found = None;
    let mut start = end;
    while start > 1 && tag - start < 255 && named(archive[start - 1]) {
        start -= 1;
        if usize::from(archive[start - 1]) == tag - start {
            found = Some(start);
        }
    }
    let name = std::str::from_utf8(&archive[found?..end]).ok()?;
    Some((found? - 1, name.rsplit(':').next().unwrap_or(name)))
}

/// Every named DXBC container in `shaders.rpf` whose name starts with `prefix`, as
/// `(name, parsed container)`.
pub fn visit_named_containers(
    game: &Path,
    prefix: &str,
    mut visit: impl FnMut(&str, Result<pengvin_shader::Container<'_>, String>),
) -> Result<(), String> {
    visit_container_bytes(game, prefix, |name, bytes| {
        visit(name, bytes.and_then(|b| pengvin_shader::Container::parse(b).map_err(|why| why.to_string())))
    })
}

/// Each named shader file of `shaders.rpf` whose name starts with `prefix`, as its inflated bytes.
pub fn visit_container_bytes(game: &Path, prefix: &str, mut visit: impl FnMut(&str, Result<&[u8], String>)) -> Result<(), String> {
    let path = game.join("shaders.rpf");
    let archive = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    visit_files(&archive, prefix, |_, _, name, bytes| visit(name, bytes));
    Ok(())
}

/// Every shader container in `archive` whose name starts with `prefix`, with its byte range in
/// the archive (`start`, `end`) and whether `prefix` is non-empty for grouping by effect bank.
pub fn visit_files(archive: &[u8], prefix: &str, mut visit: impl FnMut(usize, usize, &str, Result<&[u8], String>)) {
    let mut from = 5;
    while let Some(k) = archive.get(from..).and_then(|rest| rest.windows(4).position(|w| w == CONTAINER)) {
        let at = from + k;
        from = at + 4;
        if at + 12 > archive.len() {
            break;
        }
        let (stored, inflated) = (u32_at(archive, at - 4) as usize, u32_at(archive, at + 8) as usize);
        if stored == 0 || stored != u32_at(archive, at + 4) as usize || inflated > 16 << 20 {
            continue;
        }
        let (Some((start, name)), Some(input)) = (container_name(archive, at - 5), archive.get(at + 12..at + 12 + stored)) else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        let mut out = vec![0u8; inflated];
        let mut z = zlib_rs::Inflate::new(false, 15);
        if z.decompress(input, &mut out, zlib_rs::InflateFlush::NoFlush).is_err() || z.total_out() as usize != inflated {
            visit(start, at + 12 + stored, name, Err("container did not decompress to its declared size".into()));
            continue;
        }
        visit(start, at + 12 + stored, name, Ok(&out));
    }
}

/// All containers of `shaders.rpf` (already inflated); see [`visit_container_bytes`].
pub fn visit_container_bytes_in(archive: &[u8], prefix: &str, visit: impl FnMut(&str, Result<&[u8], String>)) {
    let mut visit = visit;
    visit_files(archive, prefix, |_, _, name, bytes| visit(name, bytes));
}

/// A shader file's source hash: its HASH part, as a stage meta ends with it ([`source_hash`]).
pub fn container_hash(bytes: &[u8]) -> Option<[u8; 16]> {
    let container = pengvin_shader::Container::parse(bytes).ok()?;
    container.part(pengvin_shader::FourCC(*b"HASH"))?.data.get(4..20)?.try_into().ok()
}

/// A graphics entry's stages that a pipeline is made of, by stream slot (0 VS, 1 PS, 5 MS).
fn entry_stage_metas<'a>(g: &Graphics<'a>) -> [(usize, Option<&'a [u8]>); 3] {
    let vertex = if g.primitive.is_some() { None } else { g.vertex };
    [(1, g.pixel), (0, vertex), (5, g.primitive)].map(|(slot, piece)| (slot, piece.map(|(_, meta)| meta)))
}

/// The source hash of each shader file entry `g`'s stages name.
pub fn entry_files(g: &Graphics<'_>) -> impl Iterator<Item = [u8; 16]> {
    entry_stage_metas(g).into_iter().filter_map(|(_, meta)| source_hash(meta?))
}

/// A shader file's signature part (`OSG1`, `ISG1`) as (lower-case semantic, index, system value)
/// rows, in order; None where it has no such part or the part is cut short.
pub fn signature_rows(bytes: &[u8], part: [u8; 4]) -> Option<Vec<(Vec<u8>, u32, u32)>> {
    let c = pengvin_shader::Container::parse(bytes).ok()?;
    let sig = c.part(pengvin_shader::FourCC(part))?.data;
    let at = |b: &[u8], o: usize| b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()));
    let (count, start) = (at(sig, 0)? as usize, at(sig, 4)? as usize);
    let mut rows = Vec::new();
    for k in 0..count.min(256) {
        let row = sig.get(start + 32 * k..start + 32 * (k + 1))?;
        let name = sig.get(at(row, 4)? as usize..)?.split(|&b| b == 0).next()?.to_ascii_lowercase();
        rows.push((name, at(row, 8)?, at(row, 12)?));
    }
    Some(rows)
}

/// Every generic input (system value 0) of a pixel file's `inputs` is among a vertex-like file's
/// `outputs` under the same semantic and index.
pub fn link_fits(outputs: &[(Vec<u8>, u32, u32)], inputs: &[(Vec<u8>, u32, u32)]) -> bool {
    inputs.iter().filter(|(_, _, sv)| *sv == 0).all(|(n, i, _)| outputs.iter().any(|(m, j, _)| m == n && i == j))
}

/// A shader file as [`pairs_within_groups`] takes it: its group (effect id, or the binary that
/// embeds it), its hash, its stream slot (0 vertex, 1 pixel, 5 mesh) and its signature rows.
pub struct GroupedFile {
    pub group: String,
    pub hash: [u8; 16],
    pub slot: usize,
    pub rows: Vec<(Vec<u8>, u32, u32)>,
}

/// The vertex x pixel pairs a stream description may name with no graphics entry pairing them:
/// each pixel file not already `paired` with each vertex-like file (VS or MS) of its group that
/// writes every generic input it reads ([`link_fits`]). Sorted, without repeats.
pub fn pairs_within_groups(files: &[GroupedFile], paired: &std::collections::HashSet<[u8; 16]>) -> Vec<([u8; 16], [u8; 16])> {
    let mut groups: HashMap<&str, (Vec<&GroupedFile>, Vec<&GroupedFile>)> = HashMap::new();
    for f in files {
        let g = groups.entry(f.group.as_str()).or_default();
        match f.slot {
            1 if !paired.contains(&f.hash) => g.1.push(f),
            0 | 5 => g.0.push(f),
            _ => {}
        }
    }
    let mut out: Vec<([u8; 16], [u8; 16])> = groups
        .values()
        .flat_map(|(vs, ps)| ps.iter().flat_map(move |p| vs.iter().filter(|v| link_fits(&v.rows, &p.rows)).map(move |v| (v.hash, p.hash))))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Each shader container embedded in `file` as its HASH and its bytes, in file order.
pub fn embedded_containers(file: &Path) -> Result<Vec<([u8; 16], Vec<u8>)>, String> {
    match fs::read(file) {
        Ok(bytes) => Ok(containers_in(&bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound && file.extension().is_some_and(|ext| ext == "dll") => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

pub fn containers_in(bytes: &[u8]) -> Vec<([u8; 16], Vec<u8>)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(k) = bytes.get(from..).and_then(|rest| rest.windows(4).position(|w| w == b"DXBC")) {
        let at = from + k;
        from = at + 4;
        let Some(size) = bytes.get(at + 24..at + 28).map(|s| u32::from_le_bytes(s.try_into().unwrap()) as usize) else { continue };
        let Some(one) = bytes.get(at..at.saturating_add(size)) else { continue };
        if let Some(hash) = container_hash(one) {
            found.push((hash, one.to_vec()));
            from = at + size.max(4);
        }
    }
    found
}

pub fn visit_embedded(bytes: &[u8], mut visit: impl FnMut(&pengvin_shader::Container<'_>, &[u8])) {
    let mut from = 0;
    while let Some(k) = bytes.get(from..).and_then(|rest| rest.windows(4).position(|w| w == b"DXBC")) {
        let at = from + k;
        from = at + 4;
        let Ok(c) = pengvin_shader::Container::parse(&bytes[at..]) else { continue };
        let size = u32_at(bytes, at + 24) as usize;
        visit(&c, &bytes[at..at + size]);
    }
}

/// The source hashes of the shader containers embedded in `file`.
pub fn embedded_hashes(file: &Path) -> Vec<[u8; 16]> {
    let Ok(bytes) = fs::read(file) else { return Vec::new() };
    let mut found = Vec::new();
    visit_embedded(&bytes, |c, _| {
        if let Some(hash) = c.part(pengvin_shader::FourCC(*b"HASH")).and_then(|p| p.data.get(4..20)) {
            found.extend(<[u8; 16]>::try_from(hash));
        }
    });
    found
}

fn zlib_header(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x78 && b[1] & 0x20 == 0 && (u16::from(b[0]) << 8 | u16::from(b[1])) % 31 == 0
}

fn find(archive: &[u8]) -> Option<usize> {
    (0..archive.len().saturating_sub(2))
        .step_by(FIRST_ALIGN)
        .filter(|&at| zlib_header(&archive[at..]))
        .find(|&at| {
            let mut head = [0u8; 4];
            stream(&archive[at..], &mut head).is_some_and(|(_, out)| out == head.len()) && &head == MAGIC
        })
}

fn stream(input: &[u8], out: &mut [u8]) -> Option<(usize, usize)> {
    let mut z = zlib_rs::Inflate::new(true, 15);
    let status = z.decompress(input, out, zlib_rs::InflateFlush::NoFlush).ok()?;
    let done = status == zlib_rs::Status::StreamEnd;
    (done || z.total_out() as usize == out.len()).then(|| (z.total_in() as usize, z.total_out() as usize))
}

fn block(input: &[u8], at: usize, out: &mut [u8]) -> Result<usize, String> {
    let want = out.len();
    let mut z = zlib_rs::Inflate::new(true, 15);
    let mut status = z
        .decompress(input, out, zlib_rs::InflateFlush::NoFlush)
        .map_err(|e| format!("pipeline database: stream at {at:#x}: {e:?}"))?;
    if status != zlib_rs::Status::StreamEnd && z.total_out() as usize == want {
        let used = z.total_in() as usize;
        status = z
            .decompress(&input[used..], &mut [0u8; 1], zlib_rs::InflateFlush::NoFlush)
            .map_err(|e| format!("pipeline database: stream at {at:#x}: {e:?}"))?;
    }
    if status != zlib_rs::Status::StreamEnd || z.total_out() as usize != want {
        return Err(format!("pipeline database: stream at {at:#x} gives {} of {want} bytes", z.total_out()));
    }
    Ok(z.total_in() as usize)
}

fn decoded_size(input: &[u8]) -> Result<usize, String> {
    let mut head = [0u8; HEADER];
    stream(input, &mut head).ok_or("pipeline database: its first stream does not inflate")?;
    let n = |at: usize| u32_at(&head, at) as usize;
    let total = HEADER
        + n(0x50) * GRAPHICS_ENTRY
        + n(0x54) * COMPUTE_ENTRY
        + 8 * (n(0x58) + n(0x5c))
        + n(0x60)
        + n(0x64);
    Ok(total)
}

fn inflate(total: usize, mut at: usize, mut read: impl FnMut(usize, &mut [u8]) -> Result<usize, String>) -> Result<Vec<u8>, String> {
    let mut data = vec![0u8; total];
    for out in data.chunks_mut(CHUNK) {
        at = (at + read(at, out)?).next_multiple_of(NEXT_ALIGN);
    }
    Ok(data)
}

/// Reads the pipeline database header alone (entry counts and decoded size) without inflating it.
pub fn database_counts(archive: &[u8]) -> Result<(usize, usize, usize), String> {
    let start = find(archive).ok_or("no pipeline database")?;
    let mut head = [0u8; HEADER];
    stream(&archive[start..], &mut head).ok_or("pipeline database: its first stream does not inflate")?;
    let n = |at: usize| u32_at(&head, at) as usize;
    Ok((n(0x50), n(0x54), decoded_size(&archive[start..])?))
}
