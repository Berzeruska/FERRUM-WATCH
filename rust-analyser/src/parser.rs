// parser.rs — Syslog parsing with regex + memory-mapped I/O
use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use memmap2::MmapOptions;
use once_cell::sync::Lazy;
use regex::Regex;
use std::fs::File;
use std::str;

use crate::classifier::RawLogEntry;

// ─────────────────────────────────────────────────────────────────────────────
// Compiled regexes (compiled once, reused across threads via Lazy)
// ─────────────────────────────────────────────────────────────────────────────

/// RFC 3164  — "Jan  1 00:00:00 hostname process[pid]: message"
static RE_RFC3164: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?x)
        ^(?P<month>[A-Za-z]{3})\s+
        (?P<day>\d{1,2})\s+
        (?P<time>\d{2}:\d{2}:\d{2})\s+
        (?P<host>\S+)\s+
        (?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s+
        (?P<message>.+)$",
    )
    .expect("RFC3164 regex must compile")
});

/// RFC 5424  — "2024-01-01T00:00:00Z hostname app - - - message"
static RE_RFC5424: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?x)
        ^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+
        (?P<host>\S+)\s+
        (?P<app>\S+)\s+
        (?P<procid>\S+)\s+
        (?P<msgid>\S+)\s+
        (?P<sd>-|\[.*?\])\s+
        (?P<message>.+)$",
    )
    .expect("RFC5424 regex must compile")
});

/// Common access log — Apache / Nginx
static RE_ACCESS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?x)
        ^(?P<ip>\S+)\s+-\s+
        (?P<user>\S+)\s+
        \[(?P<timestamp>[^\]]+)\]\s+
        "(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+
        (?P<status>\d{3})\s+
        (?P<bytes>\d+|-)"#,
    )
    .expect("Access log regex must compile")
});

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

/// Parse a log file using memory-mapped I/O.
/// Returns raw entries split by newline — suitable for parallel classification.
pub fn parse_file_mmap(path: &str) -> Result<Vec<String>> {
    let file = File::open(path).with_context(|| format!("Cannot open '{path}'"))?;
    let mmap = unsafe { MmapOptions::new().map(&file) }
        .with_context(|| format!("Cannot mmap '{path}'"))?;

    let text = str::from_utf8(&mmap).context("Log file is not valid UTF-8")?;

    let lines: Vec<String> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();

    log::info!("Parsed {} lines from '{}'", lines.len(), path);
    Ok(lines)
}

/// Parse a single log line into a `RawLogEntry`.
/// Returns `None` when the line cannot be matched by any known format.
pub fn parse_line(line: &str) -> Option<RawLogEntry> {
    parse_rfc5424(line)
        .or_else(|| parse_rfc3164(line))
        .or_else(|| parse_access_log(line))
}

// ─────────────────────────────────────────────────────────────────────────────
// Format-specific parsers
// ─────────────────────────────────────────────────────────────────────────────

fn parse_rfc5424(line: &str) -> Option<RawLogEntry> {
    let caps = RE_RFC5424.captures(line)?;
    let ts_str = caps.name("timestamp")?.as_str();
    let timestamp = DateTime::parse_from_rfc3339(ts_str)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    Some(RawLogEntry {
        timestamp,
        host: caps.name("host").map(|m| m.as_str().to_owned()),
        process: caps.name("app").map(|m| m.as_str().to_owned()),
        pid: None,
        message: caps.name("message")?.as_str().to_owned(),
        raw: line.to_owned(),
    })
}

fn parse_rfc3164(line: &str) -> Option<RawLogEntry> {
    let caps = RE_RFC3164.captures(line)?;
    let month = caps.name("month")?.as_str();
    let day = caps.name("day")?.as_str();
    let time = caps.name("time")?.as_str();

    // Build a naive datetime — RFC 3164 has no year, assume current year
    let year = Utc::now().format("%Y").to_string();
    let dt_str = format!("{year} {month} {day} {time}");
    let timestamp = NaiveDateTime::parse_from_str(&dt_str, "%Y %b %d %H:%M:%S")
        .ok()
        .map(|ndt| Utc.from_utc_datetime(&ndt))
        .unwrap_or_else(Utc::now);

    let pid = caps
        .name("pid")
        .and_then(|m| m.as_str().parse::<u32>().ok());

    Some(RawLogEntry {
        timestamp,
        host: caps.name("host").map(|m| m.as_str().to_owned()),
        process: caps.name("process").map(|m| m.as_str().to_owned()),
        pid,
        message: caps.name("message")?.as_str().to_owned(),
        raw: line.to_owned(),
    })
}

fn parse_access_log(line: &str) -> Option<RawLogEntry> {
    let caps = RE_ACCESS.captures(line)?;
    let ts_str = caps.name("timestamp")?.as_str(); // e.g. "01/Jan/2024:00:00:00 +0000"
    let timestamp = DateTime::parse_from_str(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let ip = caps.name("ip").map(|m| m.as_str());
    let method = caps.name("method").map(|m| m.as_str()).unwrap_or("-");
    let path = caps.name("path").map(|m| m.as_str()).unwrap_or("-");
    let status = caps.name("status").map(|m| m.as_str()).unwrap_or("-");

    let message = format!("{method} {path} {status}");

    Some(RawLogEntry {
        timestamp,
        host: ip.map(String::from),
        process: Some("http".to_owned()),
        pid: None,
        message,
        raw: line.to_owned(),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc3164() {
        let line = "Jan  1 00:00:01 myhost sshd[1234]: Failed password for root from 10.0.0.1 port 22 ssh2";
        let entry = parse_line(line).expect("should parse");
        assert!(entry.message.contains("Failed password"));
        assert_eq!(entry.process.as_deref(), Some("sshd"));
        assert_eq!(entry.pid, Some(1234));
    }

    #[test]
    fn parses_rfc5424() {
        let line = "2024-06-01T12:00:00Z web01 nginx - - - GET /api/data 200";
        let entry = parse_line(line).expect("should parse");
        assert!(entry.message.contains("GET"));
    }

    #[test]
    fn parses_access_log() {
        let line = r#"192.168.1.1 - admin [01/Jun/2024:12:00:00 +0000] "POST /login HTTP/1.1" 401 512"#;
        let entry = parse_line(line).expect("should parse");
        assert!(entry.message.contains("POST"));
    }

    #[test]
    fn returns_none_for_garbage() {
        assert!(parse_line("not a log line at all %%%").is_none());
    }
}
