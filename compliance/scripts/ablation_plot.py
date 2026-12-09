"""Medians of the ablation CSVs: print them as text and draw the thesis figures.

Usage (from compliance/): python scripts/ablation_plot.py [figure_dir]
Reads results/ablation/*.csv (not the dated sub-folders).
"""
import collections
import csv
import glob
import statistics as st
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

DIR = "results/ablation/"
OUT = (sys.argv[1] if len(sys.argv) > 1 else DIR + "figures") + "/"
BLUE, ORANGE, AQUA, INK, GRID = "#2a78d6", "#eb6834", "#1baf7a", "#0b0b0b", "#d9d8d4"
LEVELS = ["Baseline", "A1", "A2", "A3", "B1", "B2"]


def medians(pattern, keys, cols):
    """Median of `cols` per `keys`, pooled over every file matching `pattern`."""
    groups = collections.OrderedDict()
    for path in sorted(glob.glob(DIR + pattern)):
        with open(path) as f:
            for row in csv.DictReader(l for l in f if not l.startswith("#")):
                groups.setdefault(tuple(row[k] for k in keys), []).append([float(row[c]) for c in cols])
    return {k: [st.median(c) for c in zip(*v)] for k, v in groups.items()}


ROUND = ["paypay_s", "verifier_s", "phi_bytes", "proofs_bytes"]
levels = {**medians("E1_levels_small_ct.csv", ["value", "level"], ROUND),
          **medians("E1_levels_big_ct.csv", ["value", "level"], ROUND)}
levels_vt = medians("E1_levels_small_vartime.csv", ["value", "level"], ROUND)
shuffle = medians("E2_shuffle_ct.csv", ["n", "m"], ["prove_s", "verify_s", "proof_bytes"])
shuffle_vt = medians("E2_shuffle_vartime.csv", ["n", "m"], ["prove_s", "verify_s", "proof_bytes"])
expired = medians("E3_expired_ct.csv", ["value"], ROUND)
domestic = {**medians("E4_domestic_ct.csv", ["value"], ROUND),
            **medians("E4_domestic_k999_ct.csv", ["value"], ROUND)}
period = medians("E5_period_ct.csv", ["value"], ROUND + ["e"])
TPS = ["tps", "lat_p50_s", "lat_p95_s"]
throughput = {**medians("E8_throughput_rep*_ct.csv", ["n", "threads"], TPS),
              **medians("E8_throughput_n10k_rep*_ct.csv", ["n", "threads"], TPS)}

for name, table in [("levels", levels), ("levels_vartime", levels_vt), ("shuffle", shuffle),
                    ("shuffle_vartime", shuffle_vt), ("expired", expired), ("domestic", domestic),
                    ("period", period), ("throughput", throughput)]:
    print("\n##", name)
    for key, v in table.items():
        print(" ".join(key), " ".join(f"{x:.5g}" for x in v))

plt.rcParams.update({"font.size": 9, "text.color": INK, "axes.edgecolor": GRID, "axes.labelcolor": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                     "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
                     "legend.frameon": False, "svg.fonttype": "none"})


def save(fig, name):
    fig.tight_layout()
    fig.savefig(OUT + name + ".svg")
    fig.savefig(OUT + name + ".png", dpi=200)
    plt.close(fig)


def line(ax, x, y, colour, marker, style, label):
    ax.plot(x, y, color=colour, marker=marker, ls=style, lw=2, ms=6, label=label)


# Levels at N = 1,000 and N = 10,000 (prover time, one panel per N).
fig, axes = plt.subplots(1, 2, figsize=(6.3, 2.7))
for ax, n, scale, unit in [(axes[0], "1000", 1000, "ms"), (axes[1], "10000", 1, "s")]:
    values = [levels[(n, l)][0] * scale for l in LEVELS]
    ax.bar(LEVELS, values, color=BLUE, width=0.65)
    ax.set_title(f"N = {int(n):,}".replace(",", "."), fontsize=9)
    ax.set_ylabel(f"Waktu PayPay ({unit})")
    ax.tick_params(axis="x", labelsize=7.5)
    ax.grid(axis="x", visible=False)
save(fig, "tingkat")

# Grid rows m: prover time and proof size, two panels instead of two y axes.
fig, axes = plt.subplots(1, 2, figsize=(6.3, 2.8))
ms = ["1", "4", "8", "16", "32"]
for n, colour, marker, style in [("1000", BLUE, "o", "-"), ("10000", ORANGE, "s", "--")]:
    label = f"N = {int(n):,}".replace(",", ".")
    line(axes[0], ms, [shuffle[(n, m)][0] * 1000 for m in ms], colour, marker, style, label)
    line(axes[1], ms, [shuffle[(n, m)][2] / 1024 for m in ms], colour, marker, style, label)
for ax, label in zip(axes, ["Pembuktian (ms)", "Ukuran bukti (KB)"]):
    ax.set_yscale("log")
    ax.set_xlabel("Jumlah baris m")
    ax.set_ylabel(label)
axes[0].legend()
save(fig, "baris-kisi")

# Expired entries e and new domestic entries k at N = 1,000.
fig, axes = plt.subplots(1, 2, figsize=(6.3, 2.8), sharey=True)
for ax, table, label in [(axes[0], expired, "Catatan kedaluwarsa e"), (axes[1], domestic, "Transaksi domestik baru k")]:
    xs = [k[0] for k in table]
    line(ax, xs, [v[0] for v in table.values()], BLUE, "o", "-", "PayPay")
    line(ax, xs, [v[1] for v in table.values()], ORANGE, "s", "--", "Verifikator")
    ax.set_xlabel(label)
    ax.set_yscale("log")
axes[0].set_ylabel("Waktu satu ronde (s)")
axes[0].legend()
save(fig, "kedaluwarsa-domestik")

# Throughput against threads, with the proposal target.
fig, ax = plt.subplots(figsize=(6.3, 3.0))
threads = ["1", "2", "4", "8", "16"]
for n, colour, marker, style in [("100", BLUE, "o", "-"), ("1000", ORANGE, "s", "--"), ("10000", AQUA, "^", ":")]:
    line(ax, threads, [throughput[(n, t)][0] for t in threads], colour, marker, style,
         f"N = {int(n):,}".replace(",", "."))
ax.axhline(500, color=INK, lw=1)
ax.text(0, 570, "target proposal: 500 TPS", fontsize=8)
ax.set_yscale("log")
ax.set_ylim(0.4, 1200)
ax.set_xlabel("Jumlah thread")
ax.set_ylabel("Ronde per detik (TPS)")
ax.legend(loc="upper left", ncol=3, bbox_to_anchor=(0.0, 0.89))
save(fig, "throughput")
