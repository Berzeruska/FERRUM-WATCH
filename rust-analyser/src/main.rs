// main.rs — CLI entry point: parallel parse → classify → export
mod classifier;
mod parser;

use anyhow::{Context, Result};
use clap::{Parser as ClapParser, ValueEnum};
use classifier::{ClassifiedLogEntry, Classifier};
use indicatif::{ProgressBar, ProgressStyle};
use parser::{parse_file_mmap, parse_line};
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

// ─────────────────────────────────────────────────────────────────────────────
// CLI definition
// ─────────────────────────────────────────────────────────────────────────────

#[derive(ValueEnum, Clone, Debug)]
enum OutputFormat {
    Json,
    Csv,
}

#[derive(ClapParser, Debug)]
#[command(
    name = "log-analyzer",
    version = "1.0.0",
    about = "High-performance syslog parser & classifier (Rust + Rayon)",
    long_about = None
)]
struct Cli {
    /// Input log file (syslog / access log / RFC 5424)
    #[arg(short, long)]
    input: PathBuf,

    /// Output file path
    #[arg(short, long, default_value = "output.json")]
    output: PathBuf,

    /// Output format
    #[arg(short = 'f', long, default_value = "json")]
    format: OutputFormat,

    /// Number of Rayon worker threads (0 = auto)
    #[arg(short = 'j', long, default_value = "0")]
    threads: usize,

    /// Only emit entries with anomaly_score >= threshold
    #[arg(long, default_value = "0.0")]
    min_anomaly: f32,

    /// Pretty-print JSON output
    #[arg(long, default_value = "false")]
    pretty: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// Main
// ─────────────────────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();

    // Configure Rayon thread pool
    if cli.threads > 0 {
        rayon::ThreadPoolBuilder::new()
            .num_threads(cli.threads)
            .build_global()
            .context("Failed to configure thread pool")?;
    }

    let t0 = Instant::now();
    log::info!("Reading '{}'", cli.input.display());

    // ── 1. Parse (memory-mapped, single thread — I/O bound) ──────────────────
    let lines = parse_file_mmap(cli.input.to_str().context("Invalid input path")?)?;
    let total = lines.len();
    log::info!("Loaded {total} lines in {:.2?}", t0.elapsed());

    // ── 2. Classify (parallel, CPU bound) ────────────────────────────────────
    let pb = progress_bar(total as u64);
    let entries: Vec<ClassifiedLogEntry> = lines
        .into_par_iter()
        .filter_map(|line| {
            pb.inc(1);
            parse_line(&line).map(Classifier::classify)
        })
        .filter(|e| e.anomaly_score >= cli.min_anomaly)
        .collect();
    pb.finish_with_message("classification done");

    let classified = entries.len();
    log::info!(
        "Classified {classified}/{total} entries in {:.2?}",
        t0.elapsed()
    );

    // ── 3. Export ─────────────────────────────────────────────────────────────
    let out_path = &cli.output;
    match cli.format {
        OutputFormat::Json => write_json(&entries, out_path, cli.pretty)?,
        OutputFormat::Csv => write_csv(&entries, out_path)?,
    }

    log::info!(
        "Exported {} records to '{}' in {:.2?}",
        classified,
        out_path.display(),
        t0.elapsed()
    );

    // ── 4. Summary ────────────────────────────────────────────────────────────
    print_summary(&entries);

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Writers
// ─────────────────────────────────────────────────────────────────────────────

fn write_json(entries: &[ClassifiedLogEntry], path: &PathBuf, pretty: bool) -> Result<()> {
    let file = File::create(path).with_context(|| format!("Cannot create '{}'", path.display()))?;
    let mut writer = BufWriter::new(file);
    let json = if pretty {
        serde_json::to_string_pretty(entries)
    } else {
        serde_json::to_string(entries)
    }
    .context("JSON serialization failed")?;
    writer.write_all(json.as_bytes())?;
    Ok(())
}

fn write_csv(entries: &[ClassifiedLogEntry], path: &PathBuf) -> Result<()> {
    let file = File::create(path).with_context(|| format!("Cannot create '{}'", path.display()))?;
    let mut wtr = csv::Writer::from_writer(BufWriter::new(file));
    for entry in entries {
        wtr.serialize(entry).context("CSV serialization failed")?;
    }
    wtr.flush()?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Summary
// ─────────────────────────────────────────────────────────────────────────────

fn print_summary(entries: &[ClassifiedLogEntry]) {
    use classifier::{ImportanceLevel, SecurityLevel};

    let attacks = entries
        .iter()
        .filter(|e| e.security_level == SecurityLevel::Attack)
        .count();
    let suspicious = entries
        .iter()
        .filter(|e| e.security_level == SecurityLevel::Suspicious)
        .count();
    let critical = entries
        .iter()
        .filter(|e| e.importance_level == ImportanceLevel::Critical)
        .count();
    let avg_anomaly: f32 = if entries.is_empty() {
        0.0
    } else {
        entries.iter().map(|e| e.anomaly_score).sum::<f32>() / entries.len() as f32
    };

    println!("\n══════════ Log Analysis Summary ══════════");
    println!("  Total entries : {}", entries.len());
    println!("  🔴 Attack     : {attacks}");
    println!("  🟡 Suspicious : {suspicious}");
    println!("  🔥 Critical   : {critical}");
    println!("  ⚡ Avg anomaly: {avg_anomaly:.3}");
    println!("══════════════════════════════════════════\n");
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn progress_bar(len: u64) -> ProgressBar {
    let pb = ProgressBar::new(len);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{bar:50.cyan/blue}] {pos}/{len} ({eta})",
        )
        .unwrap()
        .progress_chars("█▉▊▋▌▍▎▏  "),
    );
    pb
}
