#!/usr/bin/env python3
"""Step 8 figures, generated from results/bench/STATS.json and raw files (no hand-entered data).
Usage: python3 bench/rf/figures.py  ->  results/figures/*.png and *.svg"""
import json, os, glob
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
S = json.load(open(os.path.join(ROOT, "results", "bench", "STATS.json")))
OUT = os.path.join(ROOT, "results", "figures"); os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 150})
C = {"B0": "#4C72B0", "SEM": "#DD8452", "ESC": "#55A868"}

def save(fig, name):
    fig.tight_layout(); fig.savefig(os.path.join(OUT, name + ".png")); fig.savefig(os.path.join(OUT, name + ".svg")); plt.close(fig); print("wrote", name)

# Fig 1: proving time vs depth (median, 95% CI)
if "E1" in S:
    fig, ax = plt.subplots(figsize=(4.2, 3))
    for key, label in [("B0", "B0 (MerkleVote-ZK)"), ("ESC", "ESC (MerkleVote-RF)")]:
        rows = sorted([c for c in S["E1"] if c["design"].startswith(key) and c["depth"]], key=lambda c: c["depth"])
        x = [c["depth"] for c in rows]; y = [c["prove"]["median"] for c in rows]
        lo = [c["prove"]["median"] - c["prove"]["medianCI95"][0] for c in rows]; hi = [c["prove"]["medianCI95"][1] - c["prove"]["median"] for c in rows]
        ax.errorbar(x, y, yerr=[lo, hi], marker="o", capsize=3, label=label, color=C[key])
    reg = [c for c in S["E1"] if c["circuit"] == "mvrf_reg"]
    if reg: ax.axhline(reg[0]["prove"]["median"], ls="--", color=C["ESC"], lw=1, label="ESC registration (once)")
    ax.set_xlabel("Merkle tree depth (capacity 2^depth)"); ax.set_ylabel("Groth16 proving time, ms"); ax.set_xticks([10, 14, 17, 20]); ax.legend(frameon=False)
    save(fig, "fig_e1_prove_vs_depth")

# Fig 2: bytes an offline voter must download vs missed epochs (depth 20, uniform)
if "E2" in S:
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3), sharey=True)
    for ax, rate in zip(axes, [0.001, 0.01]):
        row = [r for r in S["E2"] if r["depth"] == 20 and r["rate"] == rate and r["pattern"] == "uniform"][0]
        ms = [1, 10, 100, 1000]; b0 = [row["offline"][str(m)]["B0"]["mean"] / 1e6 for m in ms]; sem = [row["offline"][str(m)]["SEM"]["mean"] / 1e6 for m in ms]
        ax.plot(ms, b0, marker="o", color=C["B0"], label="B0 (strict cutover)")
        ax.plot([m for m, v in zip(ms, sem) if v > 0], [v for v in sem if v > 0], marker="s", ls="--", color=C["SEM"], label="SEM (W = 1)")
        ax.axhline(row["offline"]["1"]["B0"]["mean"] * 0 + 33.554432, color="grey", lw=0.8, ls=":")
        ax.text(1.1, 45, "full leaf list (2^20 × 32 B)", color="grey", fontsize=7)
        ax.text(1.1, 0.0012, "ESC: 0 B for every m", color=C["ESC"], fontsize=8)
        ax.set_xscale("log"); ax.set_yscale("log"); ax.set_ylim(0.001, 100); ax.set_title(f"depth 20, {rate*100:.1f}% revoked per epoch", fontsize=9); ax.set_xlabel("epochs missed (m)")
    axes[0].set_ylabel("download before voting, MB"); axes[0].legend(frameon=False, fontsize=8)
    save(fig, "fig_e2_offline_bytes")

# Fig 3: latency ECDF on the CometBFT network
L = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(ROOT, "results", "bft", "L*.json")))]
L = [r for r in L if r.get("status") == "completed"]
if L:
    fig, ax = plt.subplots(figsize=(4.2, 3))
    for key, label, col in [("ballotLatencyMs", "ballot", C["B0"]), ("revocationLatencyMs", "revocation (activation)", C["ESC"])]:
        xs = sorted(x / 1000 for r in L for x in r[key]); ys = [(i + 1) / len(xs) for i in range(len(xs))]
        ax.step(xs, ys, where="post", label=f"{label} (n={len(xs)})", color=col)
    ax.set_xlabel("submit → commit, s"); ax.set_ylabel("ECDF"); ax.legend(frameon=False, loc="upper left", fontsize=8); ax.set_title(f"4 CometBFT validators, {len(L)} runs, single host", fontsize=9)
    save(fig, "fig_e4_latency_ecdf")

# Fig 4: per-epoch delta nodes vs revocation rate (B0 cost to publish and to download each epoch)
if "E2" in S:
    fig, ax = plt.subplots(figsize=(4.2, 3))
    for d, mk in [(14, "o"), (17, "s"), (20, "^")]:
        rows = sorted([r for r in S["E2"] if r["depth"] == d and r["pattern"] == "uniform"], key=lambda r: r["rate"])
        ax.plot([r["rate"] * 100 for r in rows], [r["deltaNodesEpoch1"]["mean"] for r in rows], marker=mk, label=f"depth {d}")
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("revoked per epoch, % of registry"); ax.set_ylabel("changed tree nodes per epoch (B0)"); ax.legend(frameon=False)
    save(fig, "fig_e2_delta_nodes")
