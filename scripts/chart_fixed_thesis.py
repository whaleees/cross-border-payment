"""Render monochrome Bab 4 charts from saved fixed-count checkpoints."""
import csv
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / 'results/fixed-500000-20261213/first-100000/runtime'
OUT = ROOT / 'ta-kresna/src/undergraduate-thesis/resources'
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 9,
                     'axes.spines.top': False, 'axes.spines.right': False,
                     'svg.fonttype': 'none'})
CASES = [
    ('ibc', [('protocols_commit', 'Commit')]),
    ('mideq', [('protocols_mideq_n10_prove', 'Prove, n=10'), ('protocols_mideq_n10_verify', 'Verify, n=10')]),
    ('veq', [('protocols_veq_prove', 'Prove'), ('protocols_veq_verify', 'Verify')]),
    ('fulleq', [('protocols_fulleq_prove', 'Prove'), ('protocols_fulleq_verify', 'Verify')]),
    ('txver', [('protocols_basic_tx_prove', 'Pasangan: prove'), ('protocols_txver_prove', 'TxVer: prove'),
               ('protocols_basic_tx_verify', 'Pasangan: verify'), ('protocols_txver_verify', 'TxVer: verify')]),
    ('batchver', [('batchver_m8_verify', 'Verify, m=8')]),
]

# Size matches the thesis text width: readable at 100%, with vector output.
plt.rcParams.update({'font.size': 10, 'axes.labelsize': 10,
                     'xtick.labelsize': 9, 'ytick.labelsize': 10,
                     'svg.fonttype': 'path', 'axes.linewidth': .7})
styles = [('-', 'o', '0.12'), ('--', 's', '0.38'),
          (':', '^', '0.12'), ('-.', 'D', '0.38')]
for name, operations in CASES:
    records = []
    for key, label in operations:
        with (DATA / f'{key}_checkpoints.csv').open() as handle:
            rows = list(csv.DictReader(handle))
        assert int(rows[-1]['iterations']) == 100000
        records.append((label, rows, float(rows[-1]['mean_ns']) / 1000,
                        float(rows[-1]['stddev_ns']) / 1000))
    fig = plt.figure(figsize=(6.5, 5.5 if len(records) == 4 else 4.8))
    grid = fig.add_gridspec(2, 1, height_ratios=[1.1 if len(records) == 4 else .8, 1],
                           hspace=.88, left=.24, right=.95, top=.94, bottom=.19)
    bar, line = fig.add_subplot(grid[0]), fig.add_subplot(grid[1])
    ceiling = max(mean + sd for _, _, mean, sd in records)
    for i, (label, rows, mean, sd) in enumerate(records):
        ls, marker, color = styles[i]
        bar.barh(i, mean, height=.46, color='0.87' if i % 2 == 0 else 'white',
                 edgecolor='0.2', linewidth=.8, hatch='' if i % 2 == 0 else '///')
        bar.errorbar(mean, i, xerr=sd, fmt='none', ecolor='black', capsize=3, linewidth=1)
        bar.text(ceiling*1.07, i, f'{mean:.1f} ± {sd:.1f}'.replace('.', ','),
                 va='center', ha='left', fontsize=9)
        line.plot([int(r['iterations']) for r in rows],
                  [float(r['mean_ns'])/1000 for r in rows],
                  linestyle=ls, marker=marker, color=color, markersize=4,
                  markerfacecolor='white', markeredgewidth=.9, linewidth=1.3, label=label)
    bar.set_yticks(range(len(records)), [r[0] for r in records])
    for tick in bar.get_yticklabels():
        tick.set_fontstyle('italic')
    bar.set_ylim(len(records)-.5, -.5)
    bar.set_xlim(0, ceiling*1.6)
    bar.set_xlabel('Durasi per operasi (µs)')
    bar.set_title('(a) Rata-rata ± deviasi standar · 100.000 eksekusi', loc='left', fontsize=10, pad=12)
    bar.xaxis.set_major_locator(plt.MaxNLocator(5))
    line.set_xscale('log')
    line.set_xticks([1000, 10000, 50000, 100000], ['1', '10', '50', '100'])
    line.minorticks_off()
    line.set_xlim(850, 120000)
    line.set_ylabel('Rata-rata waktu\nper operasi (µs)')
    line.set_xlabel('Jumlah eksekusi (ribu; skala logaritmik)', labelpad=7)
    line.set_title('(b) Rata-rata waktu pada setiap titik pencatatan', loc='left', fontsize=10, pad=12)
    values = [float(r['mean_ns'])/1000 for _, rows, _, _ in records for r in rows]
    padding = max((max(values)-min(values))*.15, max(values)*.005)
    line.set_ylim(min(values)-padding, max(values)+padding)
    line.yaxis.set_major_locator(plt.MaxNLocator(4))
    line.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:g}'.replace('.', ',')))
    line.legend(loc='upper center', bbox_to_anchor=(.42, -.57), ncol=2,
                fontsize=9, frameon=False, handlelength=2.8, columnspacing=1.8)
    for label in line.get_legend().get_texts():
        label.set_fontstyle('italic')
    for ax in [bar, line]:
        ax.grid(axis='x' if ax is bar else 'y', color='0.9', linewidth=.6)
        ax.set_axisbelow(True)
        ax.tick_params(length=3, color='0.5')
    for ext in ['png', 'svg']:
        fig.savefig(OUT / f'runtime-100k-{name}.{ext}', dpi=300, bbox_inches='tight', pad_inches=.08)
    plt.close(fig)

