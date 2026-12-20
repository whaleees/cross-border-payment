"""Run and retain exact-count protocol timings and correctness trials.

    python scripts/run_fixed.py --runs 500000

Each operation/scenario saves individual nanosecond timings and cumulative
checkpoints at 1k, 10k, and every 50k, plus the final count. Suites run sequentially.
"""

import argparse
import csv
import datetime as dt
import json
import os
from pathlib import Path
import platform
import subprocess
import time
import traceback

ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=500000)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.runs <= 0:
        parser.error("--runs must be positive")
    out = (args.out or ROOT / "results" / f"fixed-{args.runs}-{dt.datetime.now():%Y%m%d-%H%M%S}").resolve()
    out.mkdir(parents=True, exist_ok=False)
    status = {"runs_per_scenario_or_operation": args.runs, "pid": os.getpid(),
              "started": dt.datetime.now().astimezone().isoformat(), "state": "starting"}

    def save_status(state):
        status.update(state=state, updated=dt.datetime.now().astimezone().isoformat())
        temporary = out / "status.tmp"
        temporary.write_text(json.dumps(status, indent=2), encoding="utf-8")
        temporary.replace(out / "status.json")

    def command(cmd, name, env=None):
        save_status(name)
        start = time.perf_counter()
        with (out / f"{name}.log").open("w", encoding="utf-8") as log:
            result = subprocess.run(cmd, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        status[f"{name}_seconds"] = time.perf_counter() - start
        if result.returncode:
            raise RuntimeError(f"{name} failed, exit {result.returncode}; see {name}.log")

    try:
        save_status("preparing")
        (out / "runtime").mkdir()
        (out / "correctness").mkdir()
        protocols = ["IDEq", "VVer", "VEq", "FullEq", "TxVer", "MIDEq (n=5)"]
        scenarios = ["honest", "false statement", "replayed to another ctx", "tampered response"]
        mapping = [{"file": f"scenario_{i + 1:02}.csv", "protocol": p, "scenario": s}
                   for i, (p, s) in enumerate((p, s) for p in protocols for s in scenarios)]
        mapping += [{"file": "scenario_25.csv", "protocol": "BatchVer (m=8)", "scenario": "honest batch"},
                    {"file": "scenario_26.csv", "protocol": "BatchVer (m=8)", "scenario": "one false proof in 8"}]
        (out / "scenario-map.json").write_text(json.dumps(mapping, indent=2), encoding="utf-8")
        metadata = {"platform": platform.platform(), "processor": platform.processor(),
                    "logical_cpus": os.cpu_count(), "runs": args.runs,
                    "git_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                    "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip()}
        (out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        for source in ["examples/runtime_fixed.rs", "tests/rates.rs"]:
            (out / Path(source).name).write_bytes((ROOT / source).read_bytes())
        env = os.environ.copy()
        env.update(RUNTIME_N=str(args.runs), RUNTIME_OUT=str(out / "runtime"),
                   RATES_N=str(args.runs), RATES_TIMINGS_DIR=str(out / "correctness"))
        command(["cargo", "run", "--release", "--example", "runtime_fixed"], "runtime", env)
        command(["cargo", "test", "--release", "--test", "rates", "--", "--ignored", "--nocapture"], "correctness", env)
        save_status("validating")
        summary = []
        for suite, expected in [("runtime", 17), ("correctness", 26)]:
            files = sorted((out / suite).glob("*_checkpoints.csv"))
            if len(files) != expected:
                raise RuntimeError(f"Expected {expected} {suite} checkpoint files, got {len(files)}")
            for path in files:
                rows = list(csv.DictReader(path.open(newline="")))
                if not rows or int(rows[-1]["iterations"]) != args.runs:
                    raise RuntimeError(f"Incomplete checkpoint file: {path}")
                raw = path.with_name(path.name.replace("_checkpoints", ""))
                with raw.open() as handle:
                    count = sum(1 for _ in handle) - 1
                if count != args.runs:
                    raise RuntimeError(f"Expected {args.runs} timings in {raw}, got {count}")
                for row in rows:
                    summary.append({"suite": suite, "operation_or_scenario": raw.stem, **row})
        fields = ["suite", "operation_or_scenario", "iterations", "accepted", "total_operation_ns",
                  "mean_ns", "stddev_ns", "min_ns", "max_ns"]
        with (out / "checkpoints.csv").open("w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(summary)
        report = [f"# Fixed-count run: {args.runs:,}", "",
                  f"Correctness: 26 scenarios x {args.runs:,} trials = {26 * args.runs:,} trials, zero errors.",
                  f"Runtime: 17 operations x {args.runs:,} measured executions = {17 * args.runs:,} executions.", "",
                  "Individual durations are retained in runtime/ and correctness/. All checkpoint summaries are in checkpoints.csv.",
                  "scenario-map.json labels correctness files. Logs contain progress and final verdict counts.", "",
                  "Runtime fixtures match benches/protocols.rs (MIDEq n=10); BatchVer verifies m=8.",
                  "Correctness uses fresh statements (MIDEq n=5), and BatchVer refreshes one of eight proofs per trial.",
                  "Runtime measurements exclude fixture setup and CSV writes. Proof creation includes its randomness; verification reuses a valid proof.",
                  "Correctness durations cover the entire scenario trial (fixture creation, proving, and checking), not isolated verification.",
                  "Each execution is timed with Instant; clock overhead is included. There are no unrecorded warmup loops.",
                  "Statistics describe individual execution durations; standard deviation is the sample standard deviation.",
                  "Checkpoint statistics are cumulative from iteration 1. total_operation_ns sums measured durations and excludes logging overhead.",
                  "Suites and operations run sequentially. These are fixed-count measurements, separate from Criterion estimates.", "",
                  "| Operation | Executions | Mean (us) | Std dev (us) |",
                  "|---|---:|---:|---:|"]
        for row in summary:
            if row["suite"] == "runtime" and int(row["iterations"]) == args.runs:
                report.append(f"| {row['operation_or_scenario']} | {args.runs:,} | {float(row['mean_ns']) / 1000:.3f} | {float(row['stddev_ns']) / 1000:.3f} |")
        (out / "README.md").write_text("\n".join(report) + "\n", encoding="utf-8")
        status["finished"] = dt.datetime.now().astimezone().isoformat()
        save_status("complete")
    except Exception:
        status["error"] = traceback.format_exc()
        save_status("failed")
        raise


if __name__ == "__main__":
    main()
