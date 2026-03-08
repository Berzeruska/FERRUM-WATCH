// classifier.rs — Rule-based + pattern-driven log classification
use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};

// ─────────────────────────────────────────────────────────────────────────────
// Domain types
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ImportanceLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SecurityLevel {
    Informational,
    Suspicious,
    Attack,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogType {
    Authentication,
    System,
    Network,
    Error,
    Access,
}

/// Intermediate structure coming from the parser — not yet classified.
#[derive(Debug, Clone)]
pub struct RawLogEntry {
    pub timestamp: DateTime<Utc>,
    pub host: Option<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub message: String,
    pub raw: String,
}

/// Final output record — written to JSON / CSV.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassifiedLogEntry {
    pub timestamp: DateTime<Utc>,
    pub host: Option<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub log_type: LogType,
    pub importance_level: ImportanceLevel,
    pub security_level: SecurityLevel,
    pub message: String,
    /// Anomaly score in [0.0, 1.0] — higher = more anomalous.
    pub anomaly_score: f32,
}

// ─────────────────────────────────────────────────────────────────────────────
// Pattern tables (compiled once)
// ─────────────────────────────────────────────────────────────────────────────

struct PatternSet {
    // Security — Attack
    attack: Regex,
    // Security — Suspicious
    suspicious: Regex,
    // Log type — Authentication
    auth: Regex,
    // Log type — Network
    network: Regex,
    // Log type — Error
    error: Regex,
    // Log type — Access (HTTP)
    access: Regex,
    // Importance — Critical keywords
    critical: Regex,
    // Importance — High keywords
    high: Regex,
    // Importance — Medium keywords
    medium: Regex,
}

static PATTERNS: Lazy<PatternSet> = Lazy::new(|| PatternSet {
    attack: Regex::new(
        r"(?i)(sql\s*injection|xss|command\s+injection|\.\./|path\s+traversal|\bshellshock\b|\bheartbleed\b|brute.?force|\bexploit\b|reverse\s+shell|bind\s+shell|metasploit|msfvenom|nmap\s+scan|masscan|nikto|hydra|medusa|john\s+the\s+ripper|hashcat|passwd\s+crack|root\s+kit|backdoor|trojan|botnet|c2\s+beacon|exfiltrat)",
    ).expect("attack regex"),

    suspicious: Regex::new(
        r"(?i)(failed\s+password|invalid\s+user|authentication\s+failure|permission\s+denied|unauthorized|refused\s+connect|port\s+scan|syn\s+flood|repeated\s+attempt|too\s+many\s+connections|rate\s+limit|forbidden|suspicious|anomal|unusual|unexpected\s+login|off.?hours|multiple\s+fail|account\s+locked|sudo.*fail|su.*fail)",
    ).expect("suspicious regex"),

    auth: Regex::new(
        r"(?i)(sshd|login|logout|pam_|sudo|su\[|su:|passwd|useradd|userdel|usermod|auth|kerberos|ldap|radius|saml|oauth|jwt|session\s+open|session\s+close|accepted\s+password|failed\s+password|publickey|keyboard.interactive)",
    ).expect("auth regex"),

    network: Regex::new(
        r"(?i)(firewall|iptables|nftables|ufw|tcp|udp|icmp|dns|dhcp|http|https|ftp|smtp|connection\s+(accept|refused|reset|close|timeout)|network\s+(up|down|error)|interface|routing|nat\s+|vpn|packet|bandwidth|latency|socket)",
    ).expect("network regex"),

    error: Regex::new(
        r"(?i)(error|err:|crit:|alert:|emerg:|panic|fatal|segfault|segmentation\s+fault|core\s+dump|oom\s+killer|out\s+of\s+memory|disk\s+full|no\s+space\s+left|i/o\s+error|kernel\s+bug|oops|exception|traceback|stack\s+trace|unhandled|abort)",
    ).expect("error regex"),

    access: Regex::new(
        r#"(?i)(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP|access\s+log|\bHTTP/\d"#,
    ).expect("access regex"),

    critical: Regex::new(
        r"(?i)(kernel\s+panic|emerg:|alert:|data\s+breach|ransomware|system\s+compromise|root\s+access\s+gained|privilege\s+escalat|zero.?day|cve-\d{4}|exploit\s+success|lateral\s+movement|data\s+exfiltrat|oom\s+killer\s+kill)",
    ).expect("critical regex"),

    high: Regex::new(
        r"(?i)(crit:|error:|failed\s+to|segfault|disk\s+full|no\s+space|service\s+down|daemon\s+fail|process\s+kill|brute\s+force|account\s+lock|multiple\s+failed|root\s+login\s+refused)",
    ).expect("high regex"),

    medium: Regex::new(
        r"(?i)(warn:|warning:|failed\s+password|invalid\s+user|connection\s+timeout|retry|retrying|degraded|high\s+load|cpu\s+.*\d{2,3}%|memory\s+.*\d{2,3}%|slow\s+query)",
    ).expect("medium regex"),
});

// ─────────────────────────────────────────────────────────────────────────────
// Classifier
// ─────────────────────────────────────────────────────────────────────────────

pub struct Classifier;

impl Classifier {
    pub fn classify(raw: RawLogEntry) -> ClassifiedLogEntry {
        let msg = &raw.message;
        let proc = raw.process.as_deref().unwrap_or("");

        let log_type = Self::classify_type(msg, proc);
        let security_level = Self::classify_security(msg);
        let importance_level = Self::classify_importance(msg, &security_level);
        let anomaly_score = Self::compute_anomaly_score(msg, &security_level, &importance_level);

        ClassifiedLogEntry {
            timestamp: raw.timestamp,
            host: raw.host,
            process: raw.process,
            pid: raw.pid,
            log_type,
            importance_level,
            security_level,
            message: raw.message,
            anomaly_score,
        }
    }

    fn classify_type(msg: &str, proc: &str) -> LogType {
        let combined = format!("{proc} {msg}");
        if PATTERNS.auth.is_match(&combined) {
            LogType::Authentication
        } else if PATTERNS.access.is_match(msg) {
            LogType::Access
        } else if PATTERNS.network.is_match(&combined) {
            LogType::Network
        } else if PATTERNS.error.is_match(msg) {
            LogType::Error
        } else {
            LogType::System
        }
    }

    fn classify_security(msg: &str) -> SecurityLevel {
        if PATTERNS.attack.is_match(msg) {
            SecurityLevel::Attack
        } else if PATTERNS.suspicious.is_match(msg) {
            SecurityLevel::Suspicious
        } else {
            SecurityLevel::Informational
        }
    }

    fn classify_importance(msg: &str, sec: &SecurityLevel) -> ImportanceLevel {
        // Attack events are at minimum High
        if PATTERNS.critical.is_match(msg) || *sec == SecurityLevel::Attack {
            ImportanceLevel::Critical
        } else if PATTERNS.high.is_match(msg) || *sec == SecurityLevel::Suspicious {
            ImportanceLevel::High
        } else if PATTERNS.medium.is_match(msg) {
            ImportanceLevel::Medium
        } else {
            ImportanceLevel::Low
        }
    }

    /// Simple heuristic anomaly score.
    /// Production systems should replace this with statistical baselines
    /// (e.g., rolling-window frequency analysis, isolation forest via FFI).
    fn compute_anomaly_score(
        msg: &str,
        sec: &SecurityLevel,
        imp: &ImportanceLevel,
    ) -> f32 {
        let mut score: f32 = match sec {
            SecurityLevel::Informational => 0.0,
            SecurityLevel::Suspicious => 0.4,
            SecurityLevel::Attack => 0.8,
        };
        score += match imp {
            ImportanceLevel::Low => 0.0,
            ImportanceLevel::Medium => 0.1,
            ImportanceLevel::High => 0.15,
            ImportanceLevel::Critical => 0.2,
        };
        // Boost for high-entropy strings (possible encoded payloads / base64)
        if looks_high_entropy(msg) {
            score += 0.1;
        }
        score.min(1.0)
    }
}

/// Very lightweight entropy proxy: flag strings with unusually long non-space tokens.
fn looks_high_entropy(s: &str) -> bool {
    s.split_whitespace()
        .any(|token| token.len() > 40 && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn make_raw(msg: &str, proc: &str) -> RawLogEntry {
        RawLogEntry {
            timestamp: Utc::now(),
            host: Some("testhost".into()),
            process: Some(proc.into()),
            pid: None,
            message: msg.into(),
            raw: msg.into(),
        }
    }

    #[test]
    fn classifies_brute_force_as_attack() {
        let raw = make_raw("brute force detected against admin account", "sshd");
        let entry = Classifier::classify(raw);
        assert_eq!(entry.security_level, SecurityLevel::Attack);
        assert_eq!(entry.importance_level, ImportanceLevel::Critical);
    }

    #[test]
    fn classifies_failed_password_as_suspicious() {
        let raw = make_raw("Failed password for root from 10.0.0.1 port 22", "sshd");
        let entry = Classifier::classify(raw);
        assert_eq!(entry.security_level, SecurityLevel::Suspicious);
        assert_eq!(entry.log_type, LogType::Authentication);
    }

    #[test]
    fn classifies_normal_cron_as_low() {
        let raw = make_raw("(root) CMD (/usr/lib/update-notifier/notify-motd)", "cron");
        let entry = Classifier::classify(raw);
        assert_eq!(entry.security_level, SecurityLevel::Informational);
        assert_eq!(entry.importance_level, ImportanceLevel::Low);
    }

    #[test]
    fn anomaly_score_in_range() {
        let raw = make_raw("SQL injection attempt detected: ' OR 1=1--", "nginx");
        let entry = Classifier::classify(raw);
        assert!(entry.anomaly_score >= 0.0 && entry.anomaly_score <= 1.0);
    }
}
