#!/usr/bin/env python3
"""
plot_results.py — Generate paper-style figures from benchmark CSV outputs.

Reads CSVs from results/ (produced by ./benchmark) and writes PNG + PDF figures
to results/figures/.

Usage:
    python3 bench/plot_results.py                 # plot all experiments
    python3 bench/plot_results.py --only e1,e5    # plot only specific ones
    python3 bench/plot_results.py --no-pdf        # skip PDF (keep PNG only)
    python3 bench/plot_results.py --results-dir results --out-dir results/figures

Dependencies: matplotlib, numpy, pandas  (see requirements.txt)
"""
import argparse
import os
import sys
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # non-interactive backend
import matplotlib.pyplot as plt
from matplotlib.ticker import LogLocator, ScalarFormatter

# ============================================================================
# Style configuration — paper-quality defaults
# ============================================================================

# Try a serif font; fall back silently if unavailable.
for _f in ("Times New Roman", "Times", "DejaVu Serif", "serif"):
    try:
        matplotlib.rcParams["font.family"] = _f
        if _f != "serif":
            matplotlib.rcParams["font.serif"] = [_f]
        break
    except Exception:
        continue

matplotlib.rcParams.update({
    "font.size":           11,
    "axes.titlesize":      12,
    "axes.labelsize":      11,
    "xtick.labelsize":     9,
    "ytick.labelsize":     9,
    "legend.fontsize":     9,
    "figure.dpi":          150,
    "savefig.dpi":         200,
    "savefig.bbox":        "tight",
    "axes.spines.top":    False,
    "axes.spines.right":  False,
    "axes.grid":          True,
    "grid.alpha":         0.25,
    "grid.linestyle":     "--",
    "axes.axisbelow":     True,
    "lines.linewidth":    1.8,
    "lines.markersize":   6,
})

# Color palette (Tableau 10 muted, color-blind friendly).
COLORS = {
    "blue":    "#4C78A8",
    "orange":  "#F58518",
    "green":   "#54A24B",
    "red":     "#E45756",
    "purple":  "#72B7B2",
    "brown":   "#9D755D",
    "pink":    "#EECA3B",
    "gray":    "#7C7C7C",
}

# ============================================================================
# Helpers
# ============================================================================

def load_csv(results_dir: Path, name: str) -> Optional[pd.DataFrame]:
    """Load a benchmark CSV, skipping comment lines starting with '#'."""
    path = results_dir / name
    if not path.exists():
        return None
    try:
        return pd.read_csv(path, comment="#")
    except Exception as e:
        print(f"  WARN: failed to read {path}: {e}", file=sys.stderr)
        return None


def save_fig(fig, out_dir: Path, name: str, no_pdf: bool = False):
    png_path = out_dir / f"{name}.png"
    fig.savefig(png_path)
    print(f"  wrote {png_path}")
    if not no_pdf:
        pdf_path = out_dir / f"{name}.pdf"
        fig.savefig(pdf_path)
        print(f"  wrote {pdf_path}")
    plt.close(fig)


def fmt_bytes(x, _pos=None):
    if x >= 1e9:
        return f"{x/1e9:.0f}G"
    if x >= 1e6:
        return f"{x/1e6:.0f}M"
    if x >= 1e3:
        return f"{x/1e3:.0f}K"
    return f"{x:.0f}"


# ============================================================================
# E1: Scaling
# ============================================================================

def plot_e1(df: pd.DataFrame, out_dir: Path, no_pdf: bool):
    if df is None or df.empty:
        print("  SKIP e1 (no data)")
        return

    # ---- Figure 1: time vs N (log-log) ----
    fig, ax = plt.subplots(figsize=(5.5, 3.8))
    ax.loglog(df["N"], df["insert_ms"], marker="o", color=COLORS["blue"],
              label="Insert (Algorithm 1)")
    ax.loglog(df["N"], df["extract_ms"], marker="s", color=COLORS["orange"],
              label="Extract (Algorithm 2)")

    # Reference slope line for O(N) — fit a line through the first & last point.
    if len(df) >= 2:
        n0, n1 = df["N"].iloc[0], df["N"].iloc[-1]
        t0 = df["insert_ms"].iloc[0]
        ref = t0 * (df["N"] / n0)  # pure linear scaling
        ax.loglog(df["N"], ref, ":", color=COLORS["gray"], alpha=0.7,
                  label=r"$O(N)$ reference")

    ax.set_xlabel(r"Database size $N$ (records)")
    ax.set_ylabel("Time (ms)")
    ax.set_title("E1: Runtime scaling vs. database size")
    ax.legend(loc="upper left", frameon=False)
    ax.grid(True, which="both", linestyle="--", alpha=0.3)
    save_fig(fig, out_dir, "e1_scaling_time", no_pdf)

    # ---- Figure 2: peak RSS vs N ----
    fig, ax = plt.subplots(figsize=(5.5, 3.8))
    ax.plot(df["N"], df["peak_rss_mb"], marker="D", color=COLORS["green"])
    ax.set_xlabel(r"Database size $N$ (records)")
    ax.set_ylabel("Peak RSS (MB)")
    ax.set_title("E1: Memory usage vs. database size")
    if df["N"].max() > 1e4:
        ax.set_xscale("log")
    save_fig(fig, out_dir, "e1_scaling_memory", no_pdf)


# ============================================================================
# E2: Privacy budget ε
# ============================================================================

def plot_e2(df: pd.DataFrame, out_dir: Path, no_pdf: bool):
    if df is None or df.empty:
        print("  SKIP e2 (no data)")
        return

    fig, ax1 = plt.subplots(figsize=(5.5, 3.8))
    ax1.plot(df["epsilon"], df["density"], marker="o", color=COLORS["blue"],
             label="Normalized density")
    ax1.set_xlabel(r"Privacy budget $\varepsilon$")
    ax1.set_ylabel(r"Normalized $\|\,M(R)-R\,\|_{1,1}$", color=COLORS["blue"])
    ax1.tick_params(axis="y", labelcolor=COLORS["blue"])

    ax2 = ax1.twinx()
    ax2.spines["right"].set_visible(True)
    ax2.plot(df["epsilon"], df["flip_rate"], marker="s", color=COLORS["orange"],
             label="Selection rate $\\approx 2p$")
    ax2.set_ylabel("Bit selection rate", color=COLORS["orange"])
    ax2.tick_params(axis="y", labelcolor=COLORS["orange"])
    ax2.set_ylim(0, 1.05)

    ax1.set_title("E2: Utility–privacy tradeoff vs. $\\varepsilon$")
    ax1.set_xlabel(r"Privacy budget $\varepsilon$")

    # Combined legend
    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="upper right", frameon=False)
    save_fig(fig, out_dir, "e2_epsilon_tradeoff", no_pdf)


# ============================================================================
# E3: Sensitivity Δ
# ============================================================================

def plot_e3(df: pd.DataFrame, out_dir: Path, no_pdf: bool):
    if df is None or df.empty:
        print("  SKIP e3 (no data)")
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 3.8))

    # Left: K and density vs Δ
    ax1.plot(df["delta"], df["K"], marker="o", color=COLORS["blue"], label=r"$K$")
    ax1.set_xlabel(r"Sensitivity $\Delta$")
    ax1.set_ylabel(r"$K = \lceil \log_2 \Delta \rceil + 1$", color=COLORS["blue"])
    ax1.tick_params(axis="y", labelcolor=COLORS["blue"])

    ax1b = ax1.twinx()
    ax1b.spines["right"].set_visible(True)
    ax1b.plot(df["delta"], df["density"], marker="s", color=COLORS["orange"],
              label="Density")
    ax1b.set_ylabel("Normalized density", color=COLORS["orange"])
    ax1b.tick_params(axis="y", labelcolor=COLORS["orange"])

    ax1.set_title(r"E3: $K$ and density vs. $\Delta$")
    l1, lab1 = ax1.get_legend_handles_labels()
    l2, lab2 = ax1b.get_legend_handles_labels()
    ax1.legend(l1 + l2, lab1 + lab2, loc="upper left", frameon=False)

    # Right: time vs Δ
    ax2.plot(df["delta"], df["insert_ms"], marker="o", color=COLORS["green"],
             label="Insert")
    ax2.plot(df["delta"], df["extract_ms"], marker="s", color=COLORS["red"],
             label="Extract")
    ax2.set_xlabel(r"Sensitivity $\Delta$")
    ax2.set_ylabel("Time (ms)")
    ax2.set_title(r"E3: Runtime vs. $\Delta$")
    ax2.legend(loc="upper left", frameon=False)

    fig.suptitle("")
    fig.tight_layout()
    save_fig(fig, out_dir, "e3_sensitivity", no_pdf)


# ============================================================================
# E4: SP count C
# ============================================================================

def plot_e4(df: pd.DataFrame, out_dir: Path, no_pdf: bool):
    if df is None or df.empty:
        print("  SKIP e4 (no data)")
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 3.8))

    # Left: threshold D vs C
    ax1.plot(df["C"], df["threshold_D"], marker="o", color=COLORS["purple"])
    ax1.set_xlabel(r"Number of SPs $C$")
    ax1.set_ylabel(r"Detection threshold $D$")
    ax1.set_title(r"E4: Threshold $D$ vs. $C$")
    ax1.set_xscale("log")

    # Right: extract time and identify time vs C
    ax2.plot(df["C"], df["extract_ms"], marker="s", color=COLORS["blue"],
             label="Extract")
    ax2.plot(df["C"], df["identify_ms"] * 1000, marker="^", color=COLORS["orange"],
             label=r"Identify ($\mu$s)")
    ax2.set_xlabel(r"Number of SPs $C$")
    ax2.set_ylabel("Time (ms / $\mu$s)")
    ax2.set_title(r"E4: Runtime vs. $C$")
    ax2.set_xscale("log")
    ax2.legend(loc="upper left", frameon=False)

    fig.tight_layout()
    save_fig(fig, out_dir, "e4_sps", no_pdf)


# ============================================================================
# E5: Attack robustness
# ============================================================================

def plot_e5(df: pd.DataFrame, out_dir: Path, no_pdf: bool):
    if df is None or df.empty:
        print("  SKIP e5 (no data)")
        return

    bitflip = df[df["attack_type"] == "bitflip"].sort_values("ratio")
    subset  = df[df["attack_type"] == "subset"].sort_values("keep_frac")

    # ---- Figure 1: bit_matches vs attack strength ----
    fig, ax = plt.subplots(figsize=(5.5, 3.8))
    if not bitflip.empty:
        ax.plot(bitflip["ratio"], bitflip["bit_matches"], marker="o",
                color=COLORS["blue"], label="Bit-flip attack")
    if not subset.empty:
        ax.plot(1.0 - subset["keep_frac"], subset["bit_matches"], marker="s",
                color=COLORS["orange"], label="Subset attack")
    # Reference: L/2 = 64 (random guessing)
    ax.axhline(64, color=COLORS["gray"], linestyle=":", alpha=0.7,
               label="Random guess (L/2)")
    # Reference: threshold D
    if not bitflip.empty:
        D = 72  # default for C=10; annotate generically
        ax.axhline(D, color=COLORS["red"], linestyle="--", alpha=0.6,
                   label=f"Threshold $D$")
    ax.set_xlabel("Attack strength (flip ratio or drop ratio)")
    ax.set_ylabel(r"Bit matches with true traitor (out of 128)")
    ax.set_ylim(0, 130)
    ax.set_title("E5: Fingerprint recovery under attack")
    ax.legend(loc="lower left", frameon=False)
    save_fig(fig, out_dir, "e5_attack_bitmatches", no_pdf)

    # ---- Figure 2: identification correctness ----
    fig, ax = plt.subplots(figsize=(5.5, 3.8))
    if not bitflip.empty:
        ax.plot(bitflip["ratio"], bitflip["correct"], marker="o",
                color=COLORS["blue"], label="Bit-flip attack")
    if not subset.empty:
        ax.plot(1.0 - subset["keep_frac"], subset["correct"], marker="s",
                color=COLORS["orange"], label="Subset attack")
    ax.set_xlabel("Attack strength (flip ratio or drop ratio)")
    ax.set_ylabel("Correct identification (1=yes, 0=no)")
    ax.set_ylim(-0.1, 1.1)
    ax.set_yticks([0, 1])
    ax.set_title("E5: Traitor identification accuracy")
    ax.legend(loc="lower left", frameon=False)
    save_fig(fig, out_dir, "e5_attack_accuracy", no_pdf)


# ============================================================================
# E6: Real datasets
# ============================================================================

def plot_e6(df: pd.DataFrame, out_dir: Path, no_pdf: bool):
    if df is None or df.empty:
        print("  SKIP e6 (no data)")
        return

    datasets = df["dataset"].tolist()
    x = np.arange(len(datasets))
    width = 0.35

    # ---- Figure 1: runtime by dataset ----
    fig, ax = plt.subplots(figsize=(6.5, 3.8))
    ax.bar(x - width/2, df["insert_ms"], width, color=COLORS["blue"],
           label="Insert")
    ax.bar(x + width/2, df["extract_ms"], width, color=COLORS["orange"],
           label="Extract")
    ax.set_xticks(x)
    ax.set_xticklabels([f"{d}\n(N={n:,})" for d, n in zip(datasets, df["N"])])
    ax.set_ylabel("Time (ms)")
    ax.set_title("E6: End-to-end runtime on Amazon review datasets")
    ax.legend(frameon=False)
    save_fig(fig, out_dir, "e6_dataset_runtime", no_pdf)

    # ---- Figure 2: throughput (rows/sec) ----
    fig, ax = plt.subplots(figsize=(6.5, 3.8))
    insert_thr = df["N"] / (df["insert_ms"] / 1000.0)
    extract_thr = df["N"] / (df["extract_ms"] / 1000.0)
    ax.bar(x - width/2, insert_thr, width, color=COLORS["green"],
           label="Insert throughput")
    ax.bar(x + width/2, extract_thr, width, color=COLORS["red"],
           label="Extract throughput")
    ax.set_xticks(x)
    ax.set_xticklabels(datasets)
    ax.set_ylabel("Throughput (records/sec)")
    ax.set_title("E6: Processing throughput")
    ax.legend(frameon=False)
    save_fig(fig, out_dir, "e6_dataset_throughput", no_pdf)


# ============================================================================
# Combined overview
# ============================================================================

def plot_e7(df: pd.DataFrame, out_dir: Path, no_pdf: bool):
    """E7: Time overhead breakdown — per-component cost for insert/extract."""
    if df is None or df.empty:
        print("  SKIP e7 (no data)")
        return

    # Also load crypto micro-benchmark if available.
    crypto_csv = out_dir.parent / "e7_crypto_micro.csv"
    crypto_df = None
    if crypto_csv.exists():
        try:
            crypto_df = pd.read_csv(crypto_csv, comment="#")
        except Exception:
            crypto_df = None

    # ---- Figure 1: stacked horizontal bar — insert vs extract breakdown ----
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))

    ins = df[df["phase"] == "insert"].sort_values("time_ms", ascending=True)
    ext = df[df["phase"] == "extract"].sort_values("time_ms", ascending=True)

    palette = [COLORS["blue"], COLORS["orange"], COLORS["green"],
               COLORS["red"], COLORS["purple"], COLORS["brown"],
               COLORS["pink"], COLORS["gray"]]

    # Insert
    if not ins.empty:
        ax1.barh(ins["component"], ins["time_ms"], color=palette[:len(ins)])
        for j, (c, t, p) in enumerate(zip(ins["component"],
                                           ins["time_ms"],
                                           ins["pct_of_total"])):
            ax1.text(t + max(ins["time_ms"]) * 0.01, j,
                       f"{p:.1f}%", va="center", fontsize=8)
    ax1.set_xlabel("Time (ms)")
    ax1.set_title(f"E7: INSERT breakdown (N={int(ins['N'].iloc[0]):,})")
    ax1.grid(True, axis="x", linestyle="--", alpha=0.3)

    # Extract
    if not ext.empty:
        ax2.barh(ext["component"], ext["time_ms"], color=palette[:len(ext)])
        for j, (c, t, p) in enumerate(zip(ext["component"],
                                           ext["time_ms"],
                                           ext["pct_of_total"])):
            ax2.text(t + max(ext["time_ms"]) * 0.01, j,
                       f"{p:.1f}%", va="center", fontsize=8)
    ax2.set_xlabel("Time (ms)")
    ax2.set_title(f"E7: EXTRACT breakdown (N={int(ext['N'].iloc[0]):,})")
    ax2.grid(True, axis="x", linestyle="--", alpha=0.3)

    fig.tight_layout()
    save_fig(fig, out_dir, "e7_overhead_breakdown", no_pdf)

    # ---- Figure 2: crypto primitives micro-benchmark ----
    if crypto_df is None or crypto_df.empty:
        print("  SKIP e7 crypto micro (no data)")
        return

    fig, ax = plt.subplots(figsize=(6.5, 3.8))
    order = crypto_df.sort_values("ns_per_call", ascending=True)
    bars = ax.barh(order["primitive"], order["ns_per_call"],
                    color=[COLORS["blue"], COLORS["orange"],
                           COLORS["green"], COLORS["red"]][:len(order)])
    for j, (name, ns) in enumerate(zip(order["primitive"],
                                          order["ns_per_call"])):
        ax.text(ns + max(order["ns_per_call"]) * 0.01, j,
                 f"{ns:.0f} ns", va="center", fontsize=9)
    ax.set_xlabel("Time per call (ns)")
    ax.set_title("E7: Cryptographic primitive cost (single-call)")
    ax.grid(True, axis="x", linestyle="--", alpha=0.3)
    save_fig(fig, out_dir, "e7_crypto_micro", no_pdf)


# ============================================================================
# Combined overview
# ============================================================================

def plot_overview(results_dir: Path, out_dir: Path, no_pdf: bool):
    """Compose a 2x3 grid of the key figures for quick at-a-glance review."""
    fig, axes = plt.subplots(2, 3, figsize=(13, 7))
    fig.suptitle("Database Fingerprinting — Performance Overview",
                 fontsize=13, y=1.02)

    def _ax(ridx, cidx):
        return axes[ridx, cidx]

    # E1
    df = load_csv(results_dir, "e1_scaling.csv")
    ax = _ax(0, 0)
    if df is not None and not df.empty:
        ax.loglog(df["N"], df["insert_ms"], marker="o", color=COLORS["blue"],
                  label="Insert")
        ax.loglog(df["N"], df["extract_ms"], marker="s", color=COLORS["orange"],
                  label="Extract")
        ax.legend(frameon=False, fontsize=8)
    ax.set_title("E1: Scaling")
    ax.set_xlabel("N")
    ax.set_ylabel("Time (ms)")

    # E2
    df = load_csv(results_dir, "e2_epsilon.csv")
    ax = _ax(0, 1)
    if df is not None and not df.empty:
        ax.plot(df["epsilon"], df["density"], marker="o", color=COLORS["blue"])
    ax.set_title("E2: Density vs. ε")
    ax.set_xlabel("ε")
    ax.set_ylabel("Density")

    # E3
    df = load_csv(results_dir, "e3_sensitivity.csv")
    ax = _ax(0, 2)
    if df is not None and not df.empty:
        ax.plot(df["delta"], df["insert_ms"], marker="o", color=COLORS["green"],
                label="Insert")
        ax.plot(df["delta"], df["extract_ms"], marker="s", color=COLORS["red"],
                label="Extract")
        ax.legend(frameon=False, fontsize=8)
    ax.set_title("E3: vs. Δ")
    ax.set_xlabel("Δ")
    ax.set_ylabel("Time (ms)")

    # E4
    df = load_csv(results_dir, "e4_sps.csv")
    ax = _ax(1, 0)
    if df is not None and not df.empty:
        ax.plot(df["C"], df["threshold_D"], marker="o", color=COLORS["purple"])
    ax.set_title("E4: Threshold D vs. C")
    ax.set_xlabel("C")
    ax.set_ylabel("D")
    ax.set_xscale("log")

    # E5
    df = load_csv(results_dir, "e5_attack.csv")
    ax = _ax(1, 1)
    if df is not None and not df.empty:
        bf = df[df["attack_type"] == "bitflip"].sort_values("ratio")
        ss = df[df["attack_type"] == "subset"].sort_values("keep_frac")
        if not bf.empty:
            ax.plot(bf["ratio"], bf["bit_matches"], marker="o",
                    color=COLORS["blue"], label="Bitflip")
        if not ss.empty:
            ax.plot(1.0 - ss["keep_frac"], ss["bit_matches"], marker="s",
                    color=COLORS["orange"], label="Subset")
        ax.axhline(64, color=COLORS["gray"], linestyle=":", alpha=0.7)
        ax.legend(frameon=False, fontsize=8)
    ax.set_title("E5: Attack robustness")
    ax.set_xlabel("Attack strength")
    ax.set_ylabel("Bit matches")

    # E6
    df = load_csv(results_dir, "e6_dataset.csv")
    ax = _ax(1, 2)
    if df is not None and not df.empty:
        x = np.arange(len(df))
        w = 0.35
        ax.bar(x - w/2, df["insert_ms"], w, color=COLORS["blue"], label="Insert")
        ax.bar(x + w/2, df["extract_ms"], w, color=COLORS["orange"], label="Extract")
        ax.set_xticks(x)
        ax.set_xticklabels(df["dataset"], fontsize=8)
        ax.legend(frameon=False, fontsize=8)
    ax.set_title("E6: Datasets")
    ax.set_ylabel("Time (ms)")

    fig.tight_layout()
    save_fig(fig, out_dir, "overview", no_pdf)


# ============================================================================
# Main
# ============================================================================

EXPERIMENTS = {
    "e1": ("e1_scaling.csv",     plot_e1),
    "e2": ("e2_epsilon.csv",      plot_e2),
    "e3": ("e3_sensitivity.csv", plot_e3),
    "e4": ("e4_sps.csv",          plot_e4),
    "e5": ("e5_attack.csv",      plot_e5),
    "e6": ("e6_dataset.csv",     plot_e6),
    "e7": ("e7_overhead.csv",    plot_e7),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default="results",
                    help="directory containing benchmark CSVs (default: results)")
    ap.add_argument("--out-dir", default=None,
                    help="directory for figures (default: <results-dir>/figures)")
    ap.add_argument("--only", default="",
                    help="comma-separated list of experiment IDs (e1,e2,...) to plot")
    ap.add_argument("--no-pdf", action="store_true",
                    help="skip PDF output, keep PNG only")
    ap.add_argument("--no-overview", action="store_true",
                    help="skip the combined overview figure")
    args = ap.parse_args()

    results_dir = Path(args.results_dir)
    out_dir = Path(args.out_dir) if args.out_dir else results_dir / "figures"
    out_dir.mkdir(parents=True, exist_ok=True)

    only = set(filter(None, args.only.split(",")))

    print(f"Reading CSVs from: {results_dir.resolve()}")
    print(f"Writing figures to: {out_dir.resolve()}")
    print()

    for exp_id, (csv_name, plot_fn) in EXPERIMENTS.items():
        if only and exp_id not in only:
            continue
        print(f"[{exp_id}] {csv_name}")
        df = load_csv(results_dir, csv_name)
        if df is None:
            print(f"  SKIP (file not found)")
            continue
        plot_fn(df, out_dir, args.no_pdf)

    if not args.no_overview:
        print("[overview]")
        plot_overview(results_dir, out_dir, args.no_pdf)

    print("\nDone.")


if __name__ == "__main__":
    main()
