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
          **medians("E1_levels_big_ct.csv", ["value", "level"], ROUND),
          **medians("E1_levels_100k_ct.csv", ["value", "level"], ROUND)}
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


# Levels at N = 1,000, N = 10,000, and N = 100,000 (prover time, one panel per N).
fig, axes = plt.subplots(1, 3, figsize=(6.8, 2.6))
for ax, n, scale, unit in [(axes[0], "1000", 1000, "ms"), (axes[1], "10000", 1, "s"), (axes[2], "100000", 1, "s")]:
    values = [levels[(n, l)][0] * scale for l in LEVELS]
    ax.bar(LEVELS, values, color=BLUE, width=0.62)
    ax.set_title(f"N = {int(n):,}".replace(",", "."), fontsize=9)
    ax.set_ylabel(f"Waktu Prover ({unit})", fontsize=8.5)
    ax.set_xticks(range(len(LEVELS)))
    ax.set_xticklabels(LEVELS, rotation=30, ha="right", fontsize=7.2)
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
    line(ax, xs, [v[0] for v in table.values()], BLUE, "o", "-", "Prover")
    line(ax, xs, [v[1] for v in table.values()], ORANGE, "s", "--", "Verifier")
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
ax.text(0, 570, "target tugas akhir: 500 TPS", fontsize=8)
ax.set_yscale("log")
ax.set_ylim(0.4, 1200)
ax.set_xlabel("Jumlah thread")
ax.set_ylabel("Ronde per detik (TPS)")
ax.legend(loc="upper left", ncol=3, bbox_to_anchor=(0.0, 0.89))
save(fig, "throughput")


# ---- Figures for chapter 4 tables. Values are copied from the book tables (content/chapters/04-bab4.typ);
# the "PayPay" and "Verifikator" columns of tabel-hasil-ronde match the E1 B2 medians above, but the
# vartime column is not fully in the CSVs, so the whole table is hardcoded.

# tabel-hasil-ronde: one full round at level B2, times in ms.
# Only constant-time prover and verifier are plotted (vartime was only measured up to N = 1,000).
ROUND_N = ["10", "100", "1000", "10000", "100000"]
ROUND_PAYPAY = [19.6, 37.6, 178.8, 1590, 15470]
ROUND_VERIFIER = [4.2, 9.7, 42.0, 361, 3200]

fig, ax = plt.subplots(figsize=(6.3, 3.0))
xs = [int(n) for n in ROUND_N]
line(ax, xs, ROUND_PAYPAY, BLUE, "o", "-", "Prover")
line(ax, xs, ROUND_VERIFIER, AQUA, "^", ":", "Verifier")
ax.set_xscale("log")
ax.set_yscale("log")
ax.set_xticks(xs)
ax.set_xticklabels([f"{x:,}".replace(",", ".") for x in xs])
ax.set_xlabel("Panjang riwayat N")
ax.set_ylabel("Waktu satu ronde (ms)")
ax.legend()
save(fig, "ronde")

# tabel-hasil-alur-lama: old (full_pipeline_demo) vs new system, N = 100, 1000, 10000.
# Prover in ms, verifier in ms; Alur A vs e = 0, Alur B vs e = 1.
OLD_N = ["100", "1000", "10000"]
OLD = {
    "A": {"prover_lama": [60.6, 1770, 54900], "prover_baru": [29.8, 157, 1460],
          "verif_lama": [6.4, 26, 163], "verif_baru": [7.6, 39, 317]},
    "B": {"prover_lama": [179, 3680, 117000], "prover_baru": [31.4, 160, 1560],
          "verif_lama": [23.2, 143, 1690], "verif_baru": [8.1, 39, 326]},
}
fig, axes = plt.subplots(2, 2, figsize=(6.3, 5.0), sharey="row")
for col, (flow, title) in enumerate([("A", "Alur A terhadap e = 0"), ("B", "Alur B terhadap e = 1")]):
    for row, (who, lama, baru) in enumerate([("Prover", "prover_lama", "prover_baru"),
                                             ("Verifikator", "verif_lama", "verif_baru")]):
        ax = axes[row][col]
        x = range(len(OLD_N))
        ax.bar([i - 0.2 for i in x], OLD[flow][lama], 0.4, color=ORANGE, label="Alur lama")
        ax.bar([i + 0.2 for i in x], OLD[flow][baru], 0.4, color=BLUE, label="Sistem ini")
        ax.set_yscale("log")
        ax.set_xticks(list(x))
        ax.set_xticklabels([f"{int(n):,}".replace(",", ".") for n in OLD_N])
        ax.grid(axis="x", visible=False)
        if row == 0:
            ax.set_title(title, fontsize=9)
        if row == 1:
            ax.set_xlabel("Panjang riwayat N")
        if col == 0:
            ax.set_ylabel(f"Waktu {who} (ms)")
axes[0][0].legend(loc="upper left")
save(fig, "alur-lama")

# tabel-hasil-komponen: proving and verification time per component (ms), sizes omitted.
COMP = [("$\Pi_{Tag}$", 0.18, 0.16),
        ("State token\n(10 pasang)", 0.11, 0.13),
        ("Bulletproofs 16-bit\n(2 tanggal tail)", 4.9, 0.69),
        ("Bulletproofs 64-bit\n(S dan B - S)", 17.1, 1.8),
        ("Shuffle\n(N = 100)", 18.2, 7.0)]
fig, ax = plt.subplots(figsize=(6.3, 3.2))
y = range(len(COMP))
ax.barh([i + 0.2 for i in y], [c[1] for c in COMP], 0.4, color=BLUE, label="Pembuktian")
ax.barh([i - 0.2 for i in y], [c[2] for c in COMP], 0.4, color=ORANGE, label="Verifikasi")
for i, c in zip(y, COMP):
    for v, dy in [(c[1], 0.2), (c[2], -0.2)]:
        ax.text(v * 1.12, i + dy, (f"{v:.1f}" if v >= 1 else f"{v:.2f}").replace(".", ","), va="center", fontsize=7.5)
ax.set_xscale("log")
ax.set_xlim(0.07, 60)
ax.set_yticks(list(y))
ax.set_yticklabels([c[0] for c in COMP], fontsize=8)
ax.invert_yaxis()
ax.grid(axis="y", visible=False)
ax.set_xlabel("Waktu (ms)")
ax.legend(loc="upper right")
save(fig, "komponen")
