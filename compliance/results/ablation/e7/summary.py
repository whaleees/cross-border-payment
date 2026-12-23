# Medians of the old pipeline logs and of the new round measured in the same session.
import csv, glob, re, statistics as st

UNIT = {"s": 1.0, "ms": 1e-3, "µs": 1e-6}
LINE = re.compile(r"\[Stage \d\] (Prover|Verifier): .*?([\d.]+) (s|ms|µs)\s*$")

for n in (100, 1000, 10000):
    runs = {"A": [], "B": []}
    for path in glob.glob(f"e7/old_n{n}_run*.txt"):
        flow, got = None, {}
        for line in open(path, encoding="utf-8"):
            if "# ALUR A" in line: flow = "A"
            if "# ALUR B" in line: flow = "B"
            m = LINE.search(line)
            if flow and m:
                side = got.setdefault(flow, {"Prover": 0.0, "Verifier": 0.0})
                side[m[1]] += float(m[2]) * UNIT[m[3]]
        for f, v in got.items():
            runs[f].append(v)
    for f, v in runs.items():
        print(f"old N={n} flow {f} runs={len(v)} prover={st.median(x['Prover'] for x in v):.4f} verifier={st.median(x['Verifier'] for x in v):.4f}")
    path = glob.glob(f"E3_expired_e7_n{n}_ct.csv")[0]
    rows = list(csv.DictReader(l for l in open(path) if not l.startswith("#")))
    for e in ("0", "1"):
        v = [r for r in rows if r["value"] == e]
        print(f"new N={n} e={e} runs={len(v)} prover={st.median(float(x['paypay_s']) for x in v):.4f} verifier={st.median(float(x['verifier_s']) for x in v):.4f}")
