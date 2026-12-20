# IBC terminal defense demonstration

Run from the IBC repository root (Rust 1.85+ with Cargo and the platform linker):

```powershell
cargo run --locked --release --example defense_demo
```

Cargo may need network access on the first build to fetch locked dependencies.
No GUI, external service, Azka crate, or integration workflow is used. The Cargo
example convention keeps code in [defense_demo.rs](../defense_demo.rs); supporting
artifacts live here. The existing `examples/demo.rs` is preserved.

The output reads protocol → scenario → explanation → expected → actual → PASS/FAIL.
`Pi.` is the ASCII spelling of Π. A normal run exits 0 only if every expectation
is met; a mismatch or unexpected error exits nonzero. The M3 input-guard panic is
caught and matched by its exact message, separately from a verifier returning
false. Other proof-generation panics are failures; verifier/setup panics are
unexpected errors. The demo uses Rust's default unwind panic strategy.

All displayed identities, values and blindings are **synthetic private inputs
disclosed for teaching**. Fixed blindings are local to this example and unsafe for
real use. The library still generates fresh proof masks with `OsRng`: fixtures and
readable outcomes are reproducible, proof bytes are deliberately not identical.
There is no seeded RNG, production change, or hardcoded verifier verdict.

Scenarios: I1/I2 check a correct/altered commitment opening; M1/M2 compare shared
and mixed identities; M3 shows the minimum input guard; V1/V2 compare equal and
unequal values across users; F1/F2/F3 distinguish a changed blinding from changed
identity or value; T1–T4 check both TxVer claims and tampered public inputs/context;
B1/B2 check an honest/tampered batch. B3 runs individual verification to locate
the bad item. Π.IDEq appears only to supply BatchVer's inputs and fallback.
See [SCENARIOS.md](SCENARIOS.md) for specifications, implementation links, and
observed outcomes.

To capture a real run and relevant checks (Python 3 required):

```powershell
python examples/defense/capture.py
```

This overwrites only `transcript.txt` and `validation.txt` here, and propagates
any failing command as a nonzero exit code. It runs the library tests, size test,
demo runner tests, formatting check for the new example, and targeted Clippy.
Library tests include some existing integration helper tests; the separate
`tests/integration.rs`, `compliance/`, rates experiment and benchmarks are not run.
Compiler build durations in logs are Cargo diagnostics, not protocol timings.

The [transcript](transcript.txt) is captured execution, not an expected-output
template. [Validation](validation.txt) records exact commands, tool versions,
source commit and results; the new example was uncommitted at capture time.
Passing examples/tests do not prove cryptographic security or establish failure
probabilities. There are no benchmark claims. Range proofs, real reference
authentication, and a production payment flow are outside this demonstration.

## Screenshot plan

No screenshots were fabricated. This session exposes command execution but no
`node_repl` entry point required by the installed Windows capture runtime, so
actual terminal-window capture was unavailable through that runtime.

For defense evidence, open Windows Terminal at the repository root, use a readable
font and run the command above. Capture actual terminal content with Snipping
Tool, saving only in `examples/defense/`: `01-inputs-ibc.png` (command, synthetic
input warning, I1/I2), `02-mideq-veq.png` (M1–M3, V1/V2),
`03-fulleq-txver.png` (F1–F3, T1–T4), `04-batch-summary.png` (B1–B3 and summary).
Scroll as needed and use additional images if text would otherwise be too small.
Keep expected and actual lines together. Do not render transcript text into a fake
terminal image. These filenames are planned artifacts, not existing screenshots.
