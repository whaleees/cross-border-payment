"""Extract the four cumulative checkpoints used by the thesis."""
import csv
from pathlib import Path

base = Path(__file__).resolve().parents[1] / 'results/fixed-500000-20261213'
out = base / 'first-100000'
for suite, count in [('runtime', 17), ('correctness', 26)]:
    folder = out / suite
    folder.mkdir(exist_ok=True, parents=True)
    files = list((base / suite).glob('*_checkpoints.csv'))
    assert len(files) == count
    for file in files:
        with file.open() as f:
            rows = [r for r in csv.DictReader(f) if int(r['iterations']) <= 100000]
        assert [int(r['iterations']) for r in rows] == [1000, 10000, 50000, 100000]
        if suite == 'correctness':
            i = int(file.stem.split('_')[1])
            assert int(rows[-1]['accepted']) == (100000 if i % 4 == 1 else 0)
        with (folder / file.name).open('w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=rows[0])
            writer.writeheader()
            writer.writerows(rows)
