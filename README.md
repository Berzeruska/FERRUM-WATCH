# 🦀 Ferrum Watch

[🇧🇷 Leia em português](README.pt-BR.md)

**Log analysis and security triage in two stages: Rust for speed, Python for insight.**

*Ferrum* is Latin for iron, the root of "Rust". *Watch* stands for continuous vigilance.

- **Rust** parses syslog (RFC 3164 and RFC 5424) and HTTP access logs, then classifies each line in parallel. Every line gets a type, an importance level, a security level and an anomaly score.
- **Python** (pandas and Plotly) aggregates the result, flags per-host outliers by z-score and builds an interactive security dashboard.

No paid tools and no cloud: one binary and one script.

## Pipeline

```
log file
   │  memory-mapped read (memmap2)
   ▼
parser.rs      RFC 3164 · RFC 5424 · nginx/apache access log (regex)
   │  Rayon: parallel classification
   ▼
classifier.rs  log_type · importance · security level · anomaly_score
   ▼
logs.json / logs.csv
   │  pandas
   ▼
analysis.py    aggregations · z-score per host · CSV reports
   │  Plotly
   ▼
dashboard.py   interactive HTML dashboard
```

## Quick start

```bash
# 1. Build (Rust stable)
cd rust-analyser && cargo build --release && cd ..

# 2. Classify the bundled sample (5,000 synthetic lines)
./rust-analyser/target/release/log-analyzer \
  --input data/system_sample.log --output data/logs.json --pretty

# 3. Dashboard
pip install pandas plotly
python3 python-analysis/dashboard.py --input data/logs.json --export-html data/dashboard.html
```

Other options: `--format csv`, `--min-anomaly 0.4` (keep only suspicious lines), `-j 4` (thread count).
`python3 python-analysis/analysis.py --input data/logs.json --output reports/` writes the CSV reports without charts.

`data/system_sample.log` is **synthetic** (generated, not a real server's log): about 80% routine lines, 17% suspicious and 3% attacks.

## Classification

| Security level | Examples |
|---|---|
| `attack` | SQL injection, path traversal, brute force, reverse shell, known tools (nmap, hydra, metasploit…) |
| `suspicious` | failed password, invalid user, connection refused, account locked |
| `informational` | successful logins, routine operations |

Importance is one of `critical` (kernel panic, OOM killer, privilege escalation, confirmed attack), `high`, `medium` or `low`.
Log type is one of `authentication`, `system`, `network`, `error` or `access`.

## Measured performance

These numbers come from a 2-core cloud VM (release build with LTO), on the sample log repeated:

| Input | Lines | Wall time | Peak RAM |
|---|---|---|---|
| `system_sample.log` | 5,000 | ~27 ms (classification) | — |
| 81 MB | 1,000,000 | 2.9 s end to end (2.3 s to classify) | ~695 MB |

Memory grows with the input: the lines are copied into a `Vec<String>` before the parallel pass. Streaming in bounded chunks is the main item on the roadmap below.

## Tests

```bash
cd rust-analyser && cargo test   # 8 classifier unit tests
```

## Stack

Rust 2021 · Rayon · memmap2 · regex + once_cell · serde / serde_json / csv · clap 4 · Python · pandas · Plotly

## Roadmap

- [ ] Stream in bounded chunks so RAM stays flat on multi-GB files
- [ ] Parsers for `journald` and `dpkg.log`
- [ ] Follow mode (`tail -f`)
- [ ] Webhook / e-mail alert when `anomaly_score > 0.8`
- [ ] Isolation Forest for anomaly detection
- [ ] Several input files in parallel

## License

[MIT](LICENSE)
