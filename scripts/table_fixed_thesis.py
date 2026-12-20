"""Generate absolute checkpoint runtime tables for the thesis."""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / 'results/fixed-500000-20261213/first-100000'
THESIS = ROOT / 'ta-kresna/src/undergraduate-thesis'
cases = [
 ('ibc', 'IBC', [('protocols_commit', 'Commit')]),
 ('mideq', 'Π.MIDEq ($n=10$)', [('protocols_mideq_n10_prove', 'Prove'), ('protocols_mideq_n10_verify', 'Verify')]),
 ('veq', 'Π.VEq', [('protocols_veq_prove', 'Prove'), ('protocols_veq_verify', 'Verify')]),
 ('fulleq', 'Π.FullEq', [('protocols_fulleq_prove', 'Prove'), ('protocols_fulleq_verify', 'Verify')]),
 ('txver', 'Π.TxVer dan Pasangan Pembanding', [('protocols_basic_tx_prove', 'Pasangan prove'), ('protocols_txver_prove', 'TxVer prove'), ('protocols_basic_tx_verify', 'Pasangan verify'), ('protocols_txver_verify', 'TxVer verify')]),
 ('batchver', 'BatchVer ($m=8$)', [('batchver_m8_verify', 'Verify')]),
]
def number(value, places=2):
    return f'{value:,.{places}f}'.replace(',', '@').replace('.', ',').replace('@', '.')

s = (THESIS / 'content.typ').read_text(encoding='utf-8')
for name, title, ops in cases:
    records = [list(csv.DictReader((DATA / 'runtime' / f'{key}_checkpoints.csv').open())) for key, _ in ops]
    # One table per operation group. Compact columns for multi-operation groups.
    single = len(ops) == 1
    metrics = {'Commit': 'Commitment time', 'Verify': 'Verification time', 'Prove': 'Proving time'}
    headers = ['Executions'] + [metrics.get(label, label)+' (µs)' for _, label in ops]
    if single:
        headers += ['Total execution time (s)']
    def header_cell(label):
        term, _, unit = label.partition(' (')
        return f'[*_{term}_' + (f' ({unit}' if unit else '') + '*]'

    heading = 'table.header('+', '.join(map(header_cell, headers))+'),'
    if name == 'txver':
        heading = ('table.header(table.cell(rowspan: 2)[*_Executions_*], '
                   'table.cell(colspan: 2, align: center)[*_Proving time_ (µs)*], '
                   'table.cell(colspan: 2, align: center)[*_Verification time_ (µs)*], '
                   '[*Π.IDEq + Π.VVer*], [*Π.TxVer*], [*Π.IDEq + Π.VVer*], [*Π.TxVer*]),')
    rows = []
    for k, row in enumerate(records[0]):
        n = int(row['iterations'])
        assert all(int(r[k]['iterations']) == n for r in records)
        cells = [number(n, 0)] + [number(float(r[k]['mean_ns']) / 1000) for r in records]
        if single:
            cells += [number(int(row['total_operation_ns']) / 1e9, 3)]
        rows.append('      '+', '.join('[*'+c+'*]' if n == 100000 else '['+c+']' for c in cells)+',')
    summary = ''
    if not single:
        summary = ('\n    #v(8pt)\n    #table(columns: (1fr, 1fr), inset: 4pt, align: (left, right),\n'
                   '      table.header([*_Operation_*], [*_Total execution time_ (s) — 100.000 _runs_*]),\n')
        for (key, _), record in zip(ops, records):
            assert int(record[-1]['iterations']) == 100000
            total = number(int(record[-1]['total_operation_ns']) / 1e9, 3)
            action = '_Proof generation_' if 'prove' in key else '_Verification_'
            group = ('Π.IDEq + Π.VVer' if 'basic_tx' in key else 'Π.TxVer') if name == 'txver' else ''
            summary += f'      [{action}{" (" + group + ")" if group else ""}], [*{total}*],\n'
        summary += '    )\n'
    table = ('#figure(kind: table,\n  text(size: 9pt)[\n    #set par(justify: false)\n'
             f'    #table(columns: {len(headers)}, inset: 4pt, align: right,\n'
             f'      {heading}\n'
             +'\n'.join(rows)+'\n    )\n'+summary+'  ],\n'
             f'  caption: [Rata-Rata Durasi {title} pada Setiap Titik Pencatatan dan Total Waktu Operasi untuk 100.000 Eksekusi],\n'
             f') <tab:checkpoint-runtime-{name}>\n')
    out = THESIS / 'resources' / f'table-runtime-100k-{name}.typ'
    out.write_text(table, encoding='utf-8')
    marker = f') <fig:runtime-100k-{name}>'
    if f'@tab:checkpoint-runtime-{name}' not in s:
        prose = (f'\n\n@tab:checkpoint-runtime-{name} menyajikan waktu rata-rata aktual, dalam mikrodetik per operasi, '
                 'dari eksekusi pertama hingga setiap titik pencatatan. Jumlah eksekusi menunjukkan banyaknya pengulangan, bukan ukuran masukan.')
        if single:
            prose += ' Total waktu operasi merupakan penjumlahan durasi operasi hingga titik tersebut, dalam detik, dan tidak mencakup waktu penulisan catatan.'
        s = s.replace(marker, marker+prose+f'\n\n#include "resources/table-runtime-100k-{name}.typ"\n')
(THESIS / 'content.typ').write_text(s, encoding='utf-8')
with (DATA / 'runtime-checkpoints-absolute.csv').open('w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(['operation', 'executions', 'mean_us', 'stddev_us', 'cumulative_measured_seconds'])
    for file in sorted((DATA / 'runtime').glob('*_checkpoints.csv')):
        for row in csv.DictReader(file.open()):
            writer.writerow([file.stem.removesuffix('_checkpoints'), row['iterations'],
                             float(row['mean_ns'])/1000, float(row['stddev_ns'])/1000,
                             int(row['total_operation_ns'])/1e9])
