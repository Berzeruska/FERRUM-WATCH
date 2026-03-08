"""
dashboard.py — Interactive Plotly dashboard for log analysis.

Usage:
    python dashboard.py                         # uses ../data/logs.json
    python dashboard.py --input my_logs.json
    python dashboard.py --export-html report.html
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots

# Reuse the loading / aggregation logic from analysis.py
from analysis import load_logs, aggregate, detect_anomalies

# ──────────────────────────────────────────────────────────────────────────────
# Color palettes
# ──────────────────────────────────────────────────────────────────────────────

IMPORTANCE_COLORS = {
    "low": "#4ade80",       # green
    "medium": "#facc15",    # yellow
    "high": "#fb923c",      # orange
    "critical": "#ef4444",  # red
}

SECURITY_COLORS = {
    "informational": "#60a5fa",  # blue
    "suspicious": "#f59e0b",     # amber
    "attack": "#dc2626",         # dark red
}

LOG_TYPE_COLORS = {
    "authentication": "#818cf8",  # indigo
    "system": "#94a3b8",          # slate
    "network": "#22d3ee",         # cyan
    "error": "#f87171",           # rose
    "access": "#34d399",          # emerald
}

DARK_BG = "#0f172a"
CARD_BG = "#1e293b"
TEXT = "#e2e8f0"
GRID = "#334155"

LAYOUT_BASE = dict(
    paper_bgcolor=DARK_BG,
    plot_bgcolor=CARD_BG,
    font=dict(color=TEXT, family="JetBrains Mono, monospace", size=12),
    xaxis=dict(gridcolor=GRID, linecolor=GRID, zerolinecolor=GRID),
    yaxis=dict(gridcolor=GRID, linecolor=GRID, zerolinecolor=GRID),
    margin=dict(l=40, r=20, t=50, b=40),
)


# ──────────────────────────────────────────────────────────────────────────────
# Chart builders
# ──────────────────────────────────────────────────────────────────────────────

def fig_logs_by_type(by_type: pd.DataFrame) -> go.Figure:
    """Bar chart — log entries by type."""
    colors = [LOG_TYPE_COLORS.get(t, "#94a3b8") for t in by_type["log_type"]]
    fig = go.Figure(
        go.Bar(
            x=by_type["log_type"],
            y=by_type["count"],
            marker_color=colors,
            text=by_type["count"],
            textposition="outside",
            textfont=dict(color=TEXT),
        )
    )
    fig.update_layout(
        title="Log Entries by Type",
        xaxis_title="Log Type",
        yaxis_title="Count",
        **LAYOUT_BASE,
    )
    return fig


def fig_importance_donut(by_importance: pd.DataFrame) -> go.Figure:
    """Donut chart — distribution of importance levels."""
    colors = [IMPORTANCE_COLORS.get(i, "#94a3b8") for i in by_importance["importance_level"]]
    fig = go.Figure(
        go.Pie(
            labels=by_importance["importance_level"],
            values=by_importance["count"],
            hole=0.55,
            marker_colors=colors,
            textinfo="label+percent",
            textfont=dict(color=TEXT),
        )
    )
    fig.update_layout(
        title="Importance Level Distribution",
        paper_bgcolor=DARK_BG,
        font=dict(color=TEXT, family="JetBrains Mono, monospace"),
        legend=dict(bgcolor=CARD_BG, bordercolor=GRID),
        margin=dict(l=20, r=20, t=50, b=20),
    )
    return fig


def fig_security_over_time(security_over_time: pd.DataFrame) -> go.Figure:
    """Line chart — suspicious + attack events over time."""
    fig = go.Figure()
    for level in ["suspicious", "attack"]:
        subset = security_over_time[security_over_time["security_level"] == level]
        if subset.empty:
            continue
        fig.add_trace(
            go.Scatter(
                x=subset["timestamp"],
                y=subset["count"],
                mode="lines+markers",
                name=level.capitalize(),
                line=dict(color=SECURITY_COLORS[level], width=2),
                marker=dict(size=6),
                fill="tozeroy",
                fillcolor=SECURITY_COLORS[level].replace(")", ", 0.15)").replace("rgb", "rgba")
                if SECURITY_COLORS[level].startswith("rgb")
                else SECURITY_COLORS[level] + "26",
            )
        )
    fig.update_layout(
        title="Security Events Over Time",
        xaxis_title="Time",
        yaxis_title="Event Count",
        legend=dict(bgcolor=CARD_BG, bordercolor=GRID),
        **LAYOUT_BASE,
    )
    return fig


def fig_anomaly_scatter(df: pd.DataFrame) -> go.Figure:
    """Scatter plot — anomaly score vs. time, colored by security level."""
    colors = [SECURITY_COLORS.get(s, "#94a3b8") for s in df["security_level"]]
    fig = go.Figure(
        go.Scatter(
            x=df["timestamp"],
            y=df["anomaly_score"],
            mode="markers",
            marker=dict(
                color=colors,
                size=9,
                opacity=0.8,
                line=dict(color="#ffffff22", width=0.5),
            ),
            text=df["message"],
            hovertemplate=(
                "<b>%{text}</b><br>"
                "Time: %{x}<br>"
                "Anomaly: %{y:.2f}<extra></extra>"
            ),
        )
    )
    fig.add_hline(
        y=0.5, line_dash="dash", line_color="#f59e0b",
        annotation_text="Alert threshold (0.5)",
        annotation_font_color=TEXT,
    )
    fig.update_layout(
        title="Anomaly Score over Time",
        xaxis_title="Time",
        yaxis_title="Anomaly Score",
        yaxis=dict(range=[0, 1.05], gridcolor=GRID),
        **LAYOUT_BASE,
    )
    return fig


def fig_threat_by_host(threat_by_host: pd.DataFrame) -> go.Figure:
    """Grouped bar chart — suspicious vs. attack events per host."""
    fig = go.Figure()
    for level in ["suspicious", "attack"]:
        subset = threat_by_host[threat_by_host["security_level"] == level]
        fig.add_trace(
            go.Bar(
                name=level.capitalize(),
                x=subset["host"],
                y=subset["count"],
                marker_color=SECURITY_COLORS[level],
            )
        )
    fig.update_layout(
        barmode="group",
        title="Threat Events by Host",
        xaxis_title="Host",
        yaxis_title="Count",
        legend=dict(bgcolor=CARD_BG, bordercolor=GRID),
        **LAYOUT_BASE,
    )
    return fig


def fig_security_donut(by_security: pd.DataFrame) -> go.Figure:
    """Donut chart — security level breakdown."""
    colors = [SECURITY_COLORS.get(s, "#94a3b8") for s in by_security["security_level"]]
    fig = go.Figure(
        go.Pie(
            labels=by_security["security_level"],
            values=by_security["count"],
            hole=0.55,
            marker_colors=colors,
            textinfo="label+percent",
            textfont=dict(color=TEXT),
        )
    )
    fig.update_layout(
        title="Security Level Breakdown",
        paper_bgcolor=DARK_BG,
        font=dict(color=TEXT, family="JetBrains Mono, monospace"),
        legend=dict(bgcolor=CARD_BG, bordercolor=GRID),
        margin=dict(l=20, r=20, t=50, b=20),
    )
    return fig


# ──────────────────────────────────────────────────────────────────────────────
# Dashboard assembly
# ──────────────────────────────────────────────────────────────────────────────

def build_dashboard(df: pd.DataFrame, aggs: dict) -> go.Figure:
    """Combine all charts into a single multi-panel dashboard figure."""
    fig = make_subplots(
        rows=3,
        cols=2,
        subplot_titles=(
            "Log Entries by Type",
            "Importance Level Distribution",
            "Security Events Over Time",
            "Anomaly Score Over Time",
            "Threat Events by Host",
            "Security Level Breakdown",
        ),
        specs=[
            [{"type": "bar"}, {"type": "pie"}],
            [{"type": "scatter", "colspan": 2}, None],
            [{"type": "bar"}, {"type": "pie"}],
        ],
        vertical_spacing=0.12,
        horizontal_spacing=0.08,
    )

    # Row 1 col 1 — logs by type
    by_type = aggs["by_type"]
    colors = [LOG_TYPE_COLORS.get(t, "#94a3b8") for t in by_type["log_type"]]
    fig.add_trace(
        go.Bar(x=by_type["log_type"], y=by_type["count"], marker_color=colors,
               text=by_type["count"], textposition="outside",
               showlegend=False),
        row=1, col=1,
    )

    # Row 1 col 2 — importance donut
    bi = aggs["by_importance"]
    fig.add_trace(
        go.Pie(
            labels=bi["importance_level"], values=bi["count"], hole=0.5,
            marker_colors=[IMPORTANCE_COLORS.get(i, "#94a3b8") for i in bi["importance_level"]],
            textinfo="label+percent", showlegend=False,
        ),
        row=1, col=2,
    )

    # Row 2 — security over time (full width)
    sot = aggs["security_over_time"]
    for level in ["suspicious", "attack"]:
        subset = sot[sot["security_level"] == level]
        if not subset.empty:
            fig.add_trace(
                go.Scatter(
                    x=subset["timestamp"], y=subset["count"],
                    mode="lines+markers", name=level.capitalize(),
                    line=dict(color=SECURITY_COLORS[level], width=2),
                    fill="tozeroy",
                ),
                row=2, col=1,
            )

    # Row 3 col 1 — threat by host
    tbh = aggs["threat_by_host"]
    for level in ["suspicious", "attack"]:
        subset = tbh[tbh["security_level"] == level]
        fig.add_trace(
            go.Bar(name=level.capitalize(), x=subset["host"], y=subset["count"],
                   marker_color=SECURITY_COLORS[level], showlegend=False),
            row=3, col=1,
        )

    # Row 3 col 2 — security donut
    bs = aggs["by_security"]
    fig.add_trace(
        go.Pie(
            labels=bs["security_level"], values=bs["count"], hole=0.5,
            marker_colors=[SECURITY_COLORS.get(s, "#94a3b8") for s in bs["security_level"]],
            textinfo="label+percent", showlegend=False,
        ),
        row=3, col=2,
    )

    fig.update_layout(
        height=1100,
        title_text="🔍 Log Analyzer — Security Dashboard",
        title_font=dict(size=22, color=TEXT),
        paper_bgcolor=DARK_BG,
        plot_bgcolor=CARD_BG,
        font=dict(color=TEXT, family="JetBrains Mono, monospace"),
        barmode="group",
    )
    fig.update_xaxes(gridcolor=GRID, linecolor=GRID)
    fig.update_yaxes(gridcolor=GRID, linecolor=GRID)

    return fig


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Log Analyzer — Plotly Dashboard")
    parser.add_argument("--input", default="../data/logs.json")
    parser.add_argument("--export-html", default=None, help="Export dashboard to HTML file")
    args = parser.parse_args()

    print(f"Loading logs from '{args.input}' …")
    df = load_logs(args.input)
    aggs = aggregate(df)

    dashboard = build_dashboard(df, aggs)

    if args.export_html:
        dashboard.write_html(args.export_html, full_html=True)
        print(f"Dashboard exported to '{args.export_html}'")
    else:
        print("Opening dashboard in browser …")
        dashboard.show()

    # Also print anomaly detection results
    flagged = detect_anomalies(df)
    if not flagged.empty:
        print(f"\n⚠  Anomaly detection flagged {len(flagged)} entries:")
        print(flagged.to_string(index=False))


if __name__ == "__main__":
    main()
