"""
analysis.py — Pandas data pipeline for classified log entries.

Usage:
    python analysis.py --input ../data/logs.json --output ./reports
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import pandas as pd


# ──────────────────────────────────────────────────────────────────────────────
# Ordered category definitions (used for sorting / color mapping)
# ──────────────────────────────────────────────────────────────────────────────

IMPORTANCE_ORDER = ["low", "medium", "high", "critical"]
SECURITY_ORDER = ["informational", "suspicious", "attack"]
LOG_TYPE_ORDER = ["authentication", "system", "network", "error", "access"]


# ──────────────────────────────────────────────────────────────────────────────
# Loading & cleaning
# ──────────────────────────────────────────────────────────────────────────────

def load_logs(path: str | Path) -> pd.DataFrame:
    """Load JSON log export produced by the Rust analyzer."""
    with open(path, "r", encoding="utf-8") as fh:
        raw: list[dict[str, Any]] = json.load(fh)

    df = pd.DataFrame(raw)

    # Timestamps
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Ordered categoricals
    df["importance_level"] = pd.Categorical(
        df["importance_level"], categories=IMPORTANCE_ORDER, ordered=True
    )
    df["security_level"] = pd.Categorical(
        df["security_level"], categories=SECURITY_ORDER, ordered=True
    )
    df["log_type"] = pd.Categorical(
        df["log_type"], categories=LOG_TYPE_ORDER, ordered=True
    )

    # Numeric
    df["anomaly_score"] = df["anomaly_score"].astype(float)

    return df


# ──────────────────────────────────────────────────────────────────────────────
# Aggregations
# ──────────────────────────────────────────────────────────────────────────────

def aggregate(df: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Return a dictionary of named aggregate tables."""
    return {
        # Count per log_type
        "by_type": (
            df.groupby("log_type", observed=True)
            .size()
            .reset_index(name="count")
            .sort_values("log_type")
        ),
        # Count per importance_level
        "by_importance": (
            df.groupby("importance_level", observed=True)
            .size()
            .reset_index(name="count")
            .sort_values("importance_level")
        ),
        # Count per security_level
        "by_security": (
            df.groupby("security_level", observed=True)
            .size()
            .reset_index(name="count")
            .sort_values("security_level")
        ),
        # Security events over time (hourly buckets)
        "security_over_time": (
            df[df["security_level"] != "informational"]
            .set_index("timestamp")
            .groupby([pd.Grouper(freq="h"), "security_level"], observed=True)
            .size()
            .reset_index(name="count")
        ),
        # Top hosts by event count
        "top_hosts": (
            df.groupby("host", dropna=True)
            .size()
            .reset_index(name="count")
            .sort_values("count", ascending=False)
            .head(15)
        ),
        # High-anomaly entries (score >= 0.5)
        "high_anomaly": (
            df[df["anomaly_score"] >= 0.5]
            .sort_values("anomaly_score", ascending=False)
            [["timestamp", "host", "process", "log_type",
              "importance_level", "security_level", "anomaly_score", "message"]]
        ),
        # Attack vs suspicious per host
        "threat_by_host": (
            df[df["security_level"].isin(["suspicious", "attack"])]
            .groupby(["host", "security_level"], observed=True)
            .size()
            .reset_index(name="count")
        ),
    }


def print_summary(df: pd.DataFrame, aggs: dict[str, pd.DataFrame]) -> None:
    """Print a quick human-readable summary to stdout."""
    print("\n" + "═" * 55)
    print("  Log Analysis Summary")
    print("═" * 55)
    print(f"  Total entries       : {len(df)}")
    print(f"  Time range          : {df['timestamp'].min()} → {df['timestamp'].max()}")
    print(f"  Unique hosts        : {df['host'].nunique()}")
    print(f"  Attack events       : {(df['security_level'] == 'attack').sum()}")
    print(f"  Suspicious events   : {(df['security_level'] == 'suspicious').sum()}")
    print(f"  Critical importance : {(df['importance_level'] == 'critical').sum()}")
    print(f"  Avg anomaly score   : {df['anomaly_score'].mean():.3f}")
    print(f"  Max anomaly score   : {df['anomaly_score'].max():.3f}")
    print("\n  Events by type:")
    print(aggs["by_type"].to_string(index=False))
    print("\n  Events by security level:")
    print(aggs["by_security"].to_string(index=False))
    print("═" * 55 + "\n")


def export_csv(aggs: dict[str, pd.DataFrame], output_dir: Path) -> None:
    """Write each aggregate table to a CSV file."""
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, frame in aggs.items():
        dest = output_dir / f"{name}.csv"
        frame.to_csv(dest, index=False)
        print(f"  Saved: {dest}")


# ──────────────────────────────────────────────────────────────────────────────
# Anomaly detection helpers
# ──────────────────────────────────────────────────────────────────────────────

def detect_anomalies(df: pd.DataFrame) -> pd.DataFrame:
    """
    Lightweight statistical anomaly detection.

    Flags entries whose anomaly_score is more than 2 standard deviations
    above the per-host mean — a simple z-score approach.
    For production, replace with Isolation Forest (scikit-learn) or
    Autoencoders trained on baseline telemetry.
    """
    host_stats = df.groupby("host")["anomaly_score"].agg(["mean", "std"]).reset_index()
    host_stats.columns = ["host", "host_mean", "host_std"]
    merged = df.merge(host_stats, on="host", how="left")
    merged["host_std"] = merged["host_std"].fillna(0.01)  # avoid division by zero
    merged["z_score"] = (merged["anomaly_score"] - merged["host_mean"]) / merged["host_std"]
    flagged = merged[merged["z_score"] > 2.0].copy()
    return flagged[["timestamp", "host", "process", "log_type",
                     "security_level", "anomaly_score", "z_score", "message"]]


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Log analysis pipeline (pandas)")
    parser.add_argument("--input", default="../data/logs.json", help="Path to logs.json")
    parser.add_argument("--output", default="./reports", help="Output directory for CSVs")
    parser.add_argument("--anomaly-report", action="store_true",
                        help="Print anomaly detection results to stdout")
    args = parser.parse_args()

    print(f"Loading logs from '{args.input}' …")
    df = load_logs(args.input)
    print(f"Loaded {len(df)} entries.")

    aggs = aggregate(df)
    print_summary(df, aggs)

    print(f"Exporting aggregate tables to '{args.output}/' …")
    export_csv(aggs, Path(args.output))

    if args.anomaly_report:
        flagged = detect_anomalies(df)
        print(f"\n  Anomaly detection flagged {len(flagged)} entries:\n")
        print(flagged.to_string(index=False))


if __name__ == "__main__":
    main()
