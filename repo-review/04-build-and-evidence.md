# How to read, run and interpret the project

Rust is the language. Cargo downloads dependencies, compiles code and runs tests. A crate is a Rust package or compilation unit. Here each Cargo.toml describes a package. The second depends on the first through the local path .. so changing the root library also changes what compliance builds against. The two src/lib.rs files expose modules. There is no need to start a separate wallet server for the story.

From the repository root in PowerShell, these commands exercise the main paths.

~~~powershell
cargo test --release --locked --lib --tests
cargo test --release --locked --manifest-path compliance/Cargo.toml --lib --tests
cargo test --release --locked --manifest-path compliance/Cargo.toml --test story
~~~

Release enables compiler optimizations. Locked asks Cargo to honor the recorded dependency versions. Tests beside the functions check small pieces. Root tests/integration.rs exercises the interface contracts. Compliance's story connects the actors. The two full commands above produced 104 root unit passes, 19 integration passes, one size pass, 127 compliance unit passes and three compliance integration passes. One slow root test was ignored by its annotation. These are fresh local results. The numerical experiments below come from existing files.

## Which experiment answers which question?

| Question | Read | Interpretation |
|---|---|---|
| What does one proof contain? | tests/sizes.rs and results/sizes.txt | Bytes counted under the chosen representation. |
| Does the verifier make expected decisions on generated examples? | tests/rates.rs | Classify known inputs. An acceptance of a generated false case is a false approval. A rejection of a valid case is a false rejection. |
| What does one prepared operation cost? | examples/runtime_fixed.rs and scripts/run_fixed.py | Durations of repeated calls. A microsecond is one millionth of a second. |
| What changes as the list grows? | benches/scaling.rs, results/*vs*.csv | Separate Criterion experiment. Compare methods within a row. |
| What extra heap space is live at peak? | examples/peak_heap.rs and results/peak-heap.csv | Extra dynamically allocated bytes during the call. Pre-existing inputs and stack space are outside this measure. |
| Where does a complete check spend time? | compliance/examples/breakdown.rs and compliance/benches/ | Separate round and component measurements with their own boundaries. |

For a quick local decision test, set RATES_N to 200 in a temporary PowerShell session and run `cargo test --release --test rates -- --ignored --nocapture`. The default in tests/rates.rs is 10,000 per scenario. This quick run does not reproduce the thesis experiment.

## How the thesis gets its numbers

The saved fixed-length experiment lives in results/fixed-500000-20261213. scripts/thesis_subset.py extracts cumulative rows up through 100,000. A checkpoint at 10,000 contains the first 1,000 observations too. It is like your average grade after ten exams including the first one. scripts/chart_fixed_thesis.py and table_fixed_thesis.py support presentation. The text under review is [undergraduate-thesis/content.typ](../ta-kresna/src/undergraduate-thesis/content.typ). Typst turns that source into a formatted document.

For a hand check, open [the commit checkpoints](../results/fixed-500000-20261213/first-100000/runtime/protocols_commit_checkpoints.csv). At 100,000 calls, total time is 8,076,833,500 nanoseconds. Divide by 100,000 and then 1,000 for 80.768335 microseconds per call. The maximum is 1,530.2 microseconds. A mean describes the center and cannot promise a deadline.

The root demo programs illustrate usage, export_pp exports public parameters, benches/protocols.rs benchmarks components, and the examples/defense material supports presentation. The scripts and thesis tooling help produce evidence and documents. They are outside the simulated payment itself.
