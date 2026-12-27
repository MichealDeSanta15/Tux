//! Offline Windows probe for PengVIn.
//!
//! Reads a title directory read-only and checks what the runtime's portable pieces can do with it
//! on Windows without opening a GPU: identify the executable, read `shaders.rpf`'s pipeline
//! database, census its embedded shader containers, and translate their GFX10 programs to SPIR-V
//! with `pengvin-shader`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use pengvin_pe::ImageInfo;
use pengvin_shader::spirv::{ShaderOptions, translate_gfx10_to_spirv};
use pengvin_shader::{FourCC, NativeProgram, HwStage, native_programs, selected_native_part};
use pengvin_shipped::Shipped;

/// The single retail build PengVIn's hooks and graphics accept (pengvin-game RETAIL_BLAKE3).
const RETAIL_BLAKE3: &str = "b99f876b74d4a77f03af5f878223b27bd647b5c35a79d5decd9f716504239e93";
const TITLE_EXE: &str = "game_scarlett_master.exe";

#[derive(Parser)]
#[command(name = "pvprobe", version, about = "Offline Windows probe for the PengVIn runtime")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Identify a title executable: PE facts, BLAKE3, and whether it is the supported build.
    Check {
        /// Title directory (holding game_scarlett_master.exe) or the executable itself.
        title: PathBuf,
    },
    /// Read the pipeline database inside shaders.rpf.
    Db {
        /// Title directory.
        title: PathBuf,
    },
    /// Census the named shader containers inside shaders.rpf.
    Containers {
        /// Title directory.
        title: PathBuf,
        /// How many example names to print.
        #[arg(long, default_value_t = 12)]
        names: usize,
    },
    /// Translate shipped GFX10 programs to SPIR-V offline.
    Translate {
        /// Title directory.
        title: PathBuf,
        /// Write up to --out-limit SPIR-V modules into this directory.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Maximum number of .spv files to write (default 8).
        #[arg(long, default_value_t = 8)]
        out_limit: usize,
        /// Only translate the containers found in the archive.
        #[arg(long)]
        containers_only: bool,
        /// Only translate the compute entries of the pipeline database.
        #[arg(long)]
        compute_only: bool,
        /// Stop after this many translated programs (for quick smoke tests).
        #[arg(long)]
        limit: Option<usize>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Check { title } => check(&title),
        Command::Db { title } => db(&title),
        Command::Containers { title, names } => containers(&title, names),
        Command::Translate { title, out, out_limit, containers_only, compute_only, limit } => {
            translate(&title, out.as_deref(), out_limit, containers_only, compute_only, limit)
        }
    }
}

fn title_exe(title: &Path) -> Result<PathBuf> {
    if title.is_file() {
        return Ok(title.to_path_buf());
    }
    let exe = title.join(TITLE_EXE);
    if exe.is_file() {
        return Ok(exe);
    }
    Err(anyhow!("{}: no {TITLE_EXE} here", title.display()))
}

fn check(title: &Path) -> Result<()> {
    let exe = title_exe(title)?;
    let data = std::fs::read(&exe).with_context(|| format!("reading {}", exe.display()))?;
    let info = ImageInfo::parse(&data).with_context(|| format!("parsing {}", exe.display()))?;
    let hash = blake3::hash(&data).to_hex().to_string();
    let matches = hash == RETAIL_BLAKE3;
    println!("file            {}", exe.display());
    println!("size            {} bytes", data.len());
    println!("blake3          {hash}");
    println!("supported build {}", if matches { "YES (retail)" } else { "NO (not RETAIL_BLAKE3)" });
    println!(
        "kind            {}  ({})",
        if info.is_dll() { "dll" } else { "exe" },
        info.subsystem_name()
    );
    println!("subsystem       {}  machine {:#06x}", info.subsystem, info.machine);
    println!("image base      {:#x}  size {:#x}  entry rva {:#x}", info.image_base, info.size_of_image, info.entry_rva);
    println!(
        "stack           reserve {:#x}  commit {:#x}",
        info.stack_reserve, info.stack_commit
    );
    println!(
        "relocations {}  exception table {}  load config {}  sections {}",
        yes(info.has_relocations),
        yes(info.has_exception_table),
        yes(info.has_load_config),
        info.sections.len()
    );
    if let Some(cv) = &info.codeview {
        println!("pdb             {}", cv.pdb_path);
    }
    println!("imports         {} functions from {} DLLs", info.import_count(), info.imports.len());
    for m in &info.imports {
        println!("  {:<44} {:>5}", m.dll, m.entries.len());
    }
    if info.import_count() != info.imports.iter().map(|m| m.entries.len()).sum::<usize>() {
        println!("note: import count differs from the listed entries");
    }
    if !matches {
        std::process::exit(1);
    }
    Ok(())
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn db(title: &Path) -> Result<()> {
    let t = Instant::now();
    let db = Shipped::open(title).map_err(|why| anyhow!(why))?;
    let open = t.elapsed();
    let (blobs, codes) = db.entry_counts();
    println!(
        "pipeline database: {} graphics entries, {} compute entries, {} blobs, {} codes, {:.1} MiB inflated (parsed in {:.2}s)",
        db.graphics_count(),
        db.compute_count(),
        blobs,
        codes,
        db.byte_len() as f64 / (1024.0 * 1024.0),
        open.as_secs_f64()
    );
    let (mut pixel, mut vertex, mut primitive, mut other) = (0usize, 0usize, 0usize, 0usize);
    let (mut g_bad, mut first_bad): (usize, Option<(usize, String)>) = (0, None);
    // Stage metadata must end with the 16-byte source hash that names its container.
    let (mut g_hashes, mut g_without) = (0usize, 0usize);
    for k in 0..db.graphics_count() {
        match db.graphics(k) {
            Ok(g) => {
                pixel += usize::from(g.pixel.is_some());
                vertex += usize::from(g.vertex_stage().is_some());
                primitive += usize::from(g.primitive.is_some());
                other += usize::from(g.other_stages);
                for pair in [g.pixel, g.vertex_stage(), g.primitive].into_iter().flatten() {
                    if pengvin_shipped::source_hash(pair.1).is_some() {
                        g_hashes += 1;
                    } else {
                        g_without += 1;
                    }
                }
            }
            Err(why) => {
                g_bad += 1;
                first_bad.get_or_insert((k, why));
            }
        }
    }
    println!("graphics stages: pixel {pixel}, vertex {vertex}, primitive (mesh) {primitive}, entries with hull/domain/geometry {other}; unreadable entries {g_bad}");
    if let Some((k, why)) = first_bad {
        println!("first unreadable graphics entry: {k}: {why}");
    }
    let (mut c_hashes, mut c_without, mut c_bad) = (0usize, 0usize, 0usize);
    for k in 0..db.compute_count() {
        match db.compute(k) {
            Ok(c) => {
                if pengvin_shipped::source_hash(c.meta).is_some() {
                    c_hashes += 1;
                } else {
                    c_without += 1;
                }
            }
            Err(_) => c_bad += 1,
        }
    }
    println!("compute entries: {c_hashes} with a source hash, {c_without} without, {c_bad} unreadable");
    Ok(())
}

fn containers(title: &Path, examples: usize) -> Result<()> {
    let path = title.join("shaders.rpf");
    let t = Instant::now();
    let archive = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    println!("read {} ({:.1} MiB) in {:.2}s", path.display(), archive.len() as f64 / (1024.0 * 1024.0), t.elapsed().as_secs_f64());
    let mut count = 0usize;
    let mut unreadable = 0usize;
    let mut parse_fail = 0usize;
    let mut parts_total = 0usize;
    let mut with_native_part = 0usize;
    let mut shown = 0usize;
    let mut bytes_inflated = 0usize;
    let mut fourcc_seen: BTreeMap<String, usize> = BTreeMap::new();
    let t = Instant::now();
    pengvin_shipped::visit_container_bytes_in(&archive, "", |name, bytes| {
        count += 1;
        let bytes = match bytes {
            Ok(b) => b,
            Err(_) => {
                unreadable += 1;
                return;
            }
        };
        bytes_inflated += bytes.len();
        let container = match pengvin_shader::Container::parse(bytes) {
            Ok(c) => c,
            Err(_) => {
                parse_fail += 1;
                return;
            }
        };
        parts_total += container.parts.len();
        for p in &container.parts {
            *fourcc_seen.entry(p.fourcc.to_string()).or_default() += 1;
        }
        let has_native = selected_native_part(&container).is_some();
        with_native_part += usize::from(has_native);
        if shown < examples {
            shown += 1;
            println!(
                "  {name}  inflated {} bytes, parts: {}",
                bytes.len(),
                container.parts.iter().map(|p| p.fourcc.to_string()).collect::<Vec<_>>().join(" ")
            );
        }
    });
    println!("containers: {count} scanned in {:.2}s; {unreadable} unreadable, {parse_fail} unparsed, {bytes_inflated} inflated bytes total", t.elapsed().as_secs_f64());
    println!("parts: {parts_total} across containers; {with_native_part} carry a DXIL/FSPX native part");
    let listed: Vec<String> = fourcc_seen.iter().map(|(k, v)| format!("{k}={v}")).collect();
    println!("part fourccs: {}", listed.join(" "));
    Ok(())
}

fn sanitize(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect()
}

struct Tally {
    ok: usize,
    failed: usize,
    terms_before: usize,
    terms_after: usize,
    by_stage: BTreeMap<(&'static str, bool), (usize, usize)>,
    reasons: BTreeMap<String, usize>,
}

impl Tally {
    fn new() -> Self {
        Self { ok: 0, failed: 0, terms_before: 0, terms_after: 0, by_stage: BTreeMap::new(), reasons: BTreeMap::new() }
    }

    fn translate(&mut self, what: &str, program: &NativeProgram, out: Option<&Path>, written: &mut usize, out_limit: usize, limit: Option<usize>) -> bool {
        if limit.is_some_and(|n| self.ok + self.failed >= n) {
            return false;
        }
        self.terms_before += program.code.len() / 4;
        let opts = ShaderOptions::from_native(program);
        match translate_gfx10_to_spirv(&program.code, &opts) {
            Ok(shader) => {
                self.ok += 1;
                self.terms_after += shader.words.len();
                self.by_stage.entry((stage_name(program.stage), program.wave64)).or_default().0 += 1;
                if let Some(dir) = out && *written < out_limit {
                    let file = dir.join(format!("{what}.spv"));
                    match std::fs::write(&file, shader.as_bytes()) {
                        Ok(()) => *written += 1,
                        Err(e) => eprintln!("{}: {e}", file.display()),
                    }
                }
                true
            }
            Err(why) => {
                self.failed += 1;
                self.by_stage.entry((stage_name(program.stage), program.wave64)).or_default().1 += 1;
                let text = why.to_string();
                let key: String = text.chars().take(120).collect();
                *self.reasons.entry(key).or_default() += 1;
                false
            }
        }
    }

    fn print(&self, label: &str) {
        println!(
            "{label}: {} translated, {} failed ({} programs); GFX10 words {} -> SPIR-V words {} ({:.1}x)",
            self.ok,
            self.failed,
            self.ok + self.failed,
            self.terms_before,
            self.terms_after,
            self.terms_after as f64 / self.terms_before.max(1) as f64
        );
        let mut stages: Vec<(&str, bool, (usize, usize))> = self.by_stage.iter().map(|((s, w), v)| (*s, *w, *v)).collect();
        stages.sort_by_key(|(s, w, _)| (*s, *w));
        for (stage, wave64, (ok, failed)) in stages {
            println!("  {stage:<6} wave{:<2} ok {ok:<5} failed {failed}", if wave64 { 64 } else { 32 });
        }
        if !self.reasons.is_empty() {
            let mut reasons: Vec<(&String, &usize)> = self.reasons.iter().collect();
            reasons.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            println!("  failure reasons (top 12):");
            for (why, n) in reasons.into_iter().take(12) {
                println!("    {n:>5}  {why}");
            }
        }
    }
}

fn stage_name(stage: HwStage) -> &'static str {
    match stage {
        HwStage::Cs => "cs",
        HwStage::Vs => "vs",
        HwStage::Ps => "ps",
        HwStage::Ms => "ms",
        HwStage::As => "as",
        HwStage::Gs => "gs",
        HwStage::Hs => "hs",
        HwStage::Ls => "ls",
        HwStage::Es => "es",
    }
}

fn translate(title: &Path, out: Option<&Path>, out_limit: usize, containers_only: bool, compute_only: bool, limit: Option<usize>) -> Result<()> {
    if let Some(dir) = out {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut written = 0usize;
    let do_containers = !compute_only;
    let do_compute = !containers_only;

    if do_containers {
        let path = title.join("shaders.rpf");
        let archive = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let mut tally = Tally::new();
        let mut containers = 0usize;
        let mut containers_with_programs = 0usize;
        let mut program_less = 0usize;
        let mut non_dxbc = 0usize;
        let mut hash_missing = 0usize;
        let t = Instant::now();
        let mut stopped = false;
        pengvin_shipped::visit_container_bytes_in(&archive, "", |name, bytes| {
            if stopped {
                return;
            }
            let Ok(bytes) = bytes else {
                non_dxbc += 1;
                return;
            };
            containers += 1;
            let Ok(container) = pengvin_shader::Container::parse(bytes) else {
                non_dxbc += 1;
                return;
            };
            let Some(part) = selected_native_part(&container) else {
                program_less += 1;
                return;
            };
            if container.part(FourCC(*b"HASH")).is_none() {
                hash_missing += 1;
            }
            let programs = match native_programs(part.data) {
                Ok(p) => p,
                Err(_) => {
                    program_less += 1;
                    return;
                }
            };
            if programs.is_empty() {
                program_less += 1;
                return;
            }
            containers_with_programs += 1;
            for (i, p) in programs.iter().enumerate() {
                let what = format!("c-{}-{}-{i}-{}", containers, sanitize(name), stage_name(p.stage));
                if !tally.translate(&what, p, out, &mut written, out_limit, limit) && limit.is_some_and(|n| tally.ok + tally.failed >= n) {
                    stopped = true;
                    break;
                }
            }
        });
        println!("containers: {containers} parsed ({containers_with_programs} with native programs, {program_less} without, {non_dxbc} unreadable/non-DXBC, {hash_missing} without HASH) in {:.1}s", t.elapsed().as_secs_f64());
        tally.print("container programs");
        if let Some(dir) = out {
            println!("wrote {written} SPIR-V modules (limit {out_limit}) to {}", dir.display());
        }
    }

    if do_compute {
        let t = Instant::now();
        let db = Shipped::open(title).map_err(|why| anyhow!(why))?;
        let mut tally = Tally::new();
        let mut unprepared = 0usize;
        for k in 0..db.compute_count() {
            if limit.is_some_and(|n| tally.ok + tally.failed >= n) {
                break;
            }
            let c = db.compute(k).map_err(|why| anyhow!(why))?;
            let program = match pengvin_shader::fspx_compute_slices(c.packet, c.hash, c.code, c.meta, None) {
                Ok(p) => p,
                Err(_) => {
                    unprepared += 1;
                    continue;
                }
            };
            let what = format!("k-{k:05}-{}", stage_name(program.stage));
            tally.translate(&what, &program, out, &mut written, out_limit, limit);
        }
        println!("compute entries: {} of {} prepared ({unprepared} malformed) in {:.1}s", db.compute_count() - unprepared, db.compute_count(), t.elapsed().as_secs_f64());
        tally.print("compute entries");
    }
    Ok(())
}
