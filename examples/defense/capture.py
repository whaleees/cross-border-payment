"""Run from any directory; keep evidence beside this script. No benchmarks."""
from pathlib import Path
import datetime
import subprocess
import sys

DEST = Path(__file__).resolve().parent
ROOT = DEST.parent.parent


def run(args):
    result = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                            errors="replace")
    return result.returncode, "$ " + subprocess.list2cmdline(args) + "\n" + result.stdout + f"\nExit code: {result.returncode}\n"


def main():
    code, transcript = run(["cargo", "run", "--locked", "--release", "--example", "defense_demo"])
    (DEST / "transcript.txt").write_text(transcript, encoding="utf-8")
    failed = code != 0
    log = "Captured UTC: " + datetime.datetime.now(datetime.timezone.utc).isoformat() + "\n"
    commands = [
        ["rustc", "--version"], ["cargo", "--version"], ["git", "rev-parse", "HEAD"],
        ["rustfmt", "--edition", "2024", "--check", "examples/defense_demo.rs"],
        ["cargo", "test", "--locked", "--release", "--lib"],
        ["cargo", "test", "--locked", "--release", "--test", "sizes"],
        ["cargo", "test", "--locked", "--release", "--example", "defense_demo"],
        ["cargo", "clippy", "--locked", "--release", "--example", "defense_demo", "--", "-D", "warnings"],
    ]
    for command in commands:
        status, output = run(command)
        log += "\n" + output
        failed |= status != 0
        print(subprocess.list2cmdline(command), "->", status, flush=True)
    (DEST / "validation.txt").write_text(log, encoding="utf-8")
    print(transcript)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
