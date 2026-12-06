"""
plot_results.py
CPTS 327 Final Project: CPA security and nonce management
Mason Nagel

Reads summary.csv and birthday.csv (written by cpa_sim.py) and draws the
figures used in the report and slides:

    fig1_win_vs_q.png               win rate vs q, one line per setup, predicted as dashed lines
    fig2_measured_vs_predicted.png  measured vs predicted for the three random setups, with y = x
    fig3_bar_q1000.png              all five setups at q = 1000
    fig4_birthday.png               any-pair collision chance vs the birthday formula

Usage:
    python plot_results.py                 # reads and writes ../results
    python plot_results.py --dir ../results
"""

import argparse
import csv
import math
import os

import matplotlib
matplotlib.use("Agg")          # no window needed, just write PNG files
import matplotlib.pyplot as plt

# One fixed color and marker per setup, so every figure uses the same identity.
# Colors come from a palette checked for color-blind separation; the markers
# mean the lines can still be told apart in black and white.
STYLE = {
    "rand8":           {"color": "#257de0", "marker": "o", "label": "rand8 (N = 2^8)"},
    "rand16":          {"color": "#f47230", "marker": "s", "label": "rand16 (N = 2^16)"},
    "rand32":          {"color": "#00b894", "marker": "^", "label": "rand32 (N = 2^32)"},
    "counter":         {"color": "#6a4ce2", "marker": "D", "label": "counter"},
    "counter_restart": {"color": "#ec4647", "marker": "X", "label": "counter_restart"},
}
SETUPS = list(STYLE)
TEXT = "#191919"
MUTED = "#666666"
GRID = "#e6e6e6"


def load_summary(path):
    """Return {setup: list of row dicts sorted by q}."""
    data = {s: [] for s in SETUPS}
    with open(path) as f:
        for row in csv.DictReader(f):
            for key in ("q", "trials", "hits", "wins"):
                row[key] = int(row[key])
            for key in ("measured_win", "predicted_win", "ci_low", "ci_high", "hit_rate"):
                row[key] = float(row[key])
            data[row["setup"]].append(row)
    for s in data:
        data[s].sort(key=lambda r: r["q"])
    return data


def style_axes(ax):
    """Light grid, no top/right spines, muted tick labels."""
    ax.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#bbbbbb")
    ax.tick_params(colors=MUTED, labelsize=9)


def fig1(data, outdir, trials):
    fig, ax = plt.subplots(figsize=(7.2, 4.4), dpi=200)
    for s in SETUPS:
        rows = data[s]
        q = [r["q"] for r in rows]
        meas = [r["measured_win"] for r in rows]
        pred = [r["predicted_win"] for r in rows]
        lo = [r["measured_win"] - r["ci_low"] for r in rows]
        hi = [r["ci_high"] - r["measured_win"] for r in rows]
        st = STYLE[s]
        ax.plot(q, pred, linestyle="--", linewidth=1.2, color=st["color"], alpha=0.7)
        ax.errorbar(q, meas, yerr=[lo, hi], color=st["color"], marker=st["marker"],
                    markersize=6, linewidth=2, capsize=2, label=st["label"],
                    markeredgecolor="white", markeredgewidth=0.8)
    ax.axhline(0.5, color=MUTED, linewidth=1, linestyle=":")
    ax.text(1500, 0.455, "random guessing (0.5)", color=MUTED, fontsize=8)
    ax.set_xscale("log")
    ax.set_ylim(0.44, 1.03)
    ax.set_xlabel("oracle queries before the challenge, q (log scale)", color=TEXT)
    ax.set_ylabel("attacker win rate", color=TEXT)
    ax.set_title(f"Figure 1. Win rate vs q ({trials} trials per point, 95% CI bars; "
                 "dashed = predicted)", fontsize=10, color=TEXT, loc="left")
    style_axes(ax)
    ax.legend(fontsize=8, frameon=False, loc="center left")
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "fig1_win_vs_q.png"))
    plt.close(fig)


def fig2(data, outdir):
    fig, ax = plt.subplots(figsize=(5.2, 5.0), dpi=200)
    ax.plot([0.45, 1.02], [0.45, 1.02], color=MUTED, linewidth=1, linestyle="--",
            label="y = x (perfect agreement)")
    for s in ("rand8", "rand16", "rand32"):
        rows = data[s]
        pred = [r["predicted_win"] for r in rows]
        meas = [r["measured_win"] for r in rows]
        lo = [r["measured_win"] - r["ci_low"] for r in rows]
        hi = [r["ci_high"] - r["measured_win"] for r in rows]
        st = STYLE[s]
        ax.errorbar(pred, meas, yerr=[lo, hi], fmt=st["marker"], color=st["color"],
                    markersize=7, capsize=2, label=st["label"],
                    markeredgecolor="white", markeredgewidth=0.8)
    ax.set_xlim(0.45, 1.02)
    ax.set_ylim(0.45, 1.02)
    ax.set_aspect("equal")
    ax.set_xlabel("predicted win rate, 1/2 + P(hit)/2", color=TEXT)
    ax.set_ylabel("measured win rate", color=TEXT)
    ax.set_title("Figure 2. Measured vs predicted (random nonces)", fontsize=10,
                 color=TEXT, loc="left")
    style_axes(ax)
    ax.legend(fontsize=8, frameon=False, loc="upper left")
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "fig2_measured_vs_predicted.png"))
    plt.close(fig)


def fig3(data, outdir, q_pick=1000):
    fig, ax = plt.subplots(figsize=(7.0, 3.8), dpi=200)
    vals, errs_lo, errs_hi, colors, names, preds = [], [], [], [], [], []
    for s in SETUPS:
        row = next(r for r in data[s] if r["q"] == q_pick)
        vals.append(row["measured_win"])
        errs_lo.append(row["measured_win"] - row["ci_low"])
        errs_hi.append(row["ci_high"] - row["measured_win"])
        preds.append(row["predicted_win"])
        colors.append(STYLE[s]["color"])
        names.append(s)
    x = range(len(SETUPS))
    ax.bar(x, vals, color=colors, width=0.6, yerr=[errs_lo, errs_hi], capsize=3,
           error_kw={"ecolor": MUTED, "linewidth": 1})
    for i, (v, p) in enumerate(zip(vals, preds)):
        ax.text(i, v + 0.02, f"{v:.3f}", ha="center", fontsize=9, color=TEXT)
        ax.hlines(p, i - 0.32, i + 0.32, color=TEXT, linestyle="--", linewidth=1)
    ax.axhline(0.5, color=MUTED, linewidth=1, linestyle=":")
    ax.set_xticks(list(x))
    ax.set_xticklabels(names, fontsize=9)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("attacker win rate", color=TEXT)
    ax.set_title(f"Figure 3. All five setups at q = {q_pick} (dashed tick = predicted)",
                 fontsize=10, color=TEXT, loc="left")
    style_axes(ax)
    ax.grid(axis="x", visible=False)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "fig3_bar_q1000.png"))
    plt.close(fig)


def fig4(path, outdir):
    rows = []
    with open(path) as f:
        for r in csv.DictReader(f):
            rows.append({"bits": int(r["bits"]), "N": int(r["N"]), "q": int(r["q"]),
                         "measured": float(r["measured"])})
    fig, ax = plt.subplots(figsize=(7.0, 4.2), dpi=200)
    colors = {8: "#257de0", 16: "#f47230", 24: "#00b894"}
    markers = {8: "o", 16: "s", 24: "^"}
    for bits in (8, 16, 24):
        pts = [r for r in rows if r["bits"] == bits]
        n = pts[0]["N"]
        qmax = max(r["q"] for r in pts) * 1.3
        qs = [2 + i * (qmax - 2) / 300 for i in range(301)]
        ax.plot(qs, [1 - math.exp(-q * (q - 1) / (2 * n)) for q in qs],
                color=colors[bits], linewidth=1.2, linestyle="--", alpha=0.8)
        ax.plot([r["q"] for r in pts], [r["measured"] for r in pts], markers[bits],
                color=colors[bits], markersize=7, markeredgecolor="white",
                label=f"N = 2^{bits} (50% near q = {1.1774 * math.sqrt(n):,.0f})")
    ax.axhline(0.5, color=MUTED, linewidth=1, linestyle=":")
    ax.set_xscale("log")
    ax.set_xlabel("nonces drawn, q (log scale)", color=TEXT)
    ax.set_ylabel("P(any two nonces collide)", color=TEXT)
    ax.set_title("Figure 4. Birthday bound: measured points vs 1 - exp(-q(q-1)/2N) (dashed)",
                 fontsize=10, color=TEXT, loc="left")
    style_axes(ax)
    ax.legend(fontsize=8, frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=3)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "fig4_birthday.png"))
    plt.close(fig)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description="Plot the CPA nonce experiment results")
    parser.add_argument("--dir", default=os.path.join(here, "..", "results"))
    args = parser.parse_args()

    data = load_summary(os.path.join(args.dir, "summary.csv"))
    trials = data["rand8"][0]["trials"]
    fig1(data, args.dir, trials)
    fig2(data, args.dir)
    fig3(data, args.dir)
    bday = os.path.join(args.dir, "birthday.csv")
    if os.path.exists(bday):
        fig4(bday, args.dir)
    print(f"Figures written to {os.path.abspath(args.dir)}")


if __name__ == "__main__":
    main()
