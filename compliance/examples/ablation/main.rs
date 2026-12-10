// Ablation experiments (todo.md, Fase 1). One subcommand per experiment; each writes
// raw rows to results/ablation/<name>_<mode>.csv (one row per run) and prints a summary.
//
//   cargo run --release --example ablation -- levels n=10,100,1000,10000 runs=20
//   cargo run --release --example ablation -- expired n=1000 e=0,1,10,100,500 runs=20
//   cargo run --release --example ablation -- domestic n=1000 k=0,1,10,100,999 runs=20
//   cargo run --release --example ablation -- period n=1000 t=30,90,365 runs=20
//   cargo run --release --example ablation -- shuffle n=100,1000,10000 m=1,4,8,16,32 runs=10
//   cargo run --release --example ablation -- throughput n=100,1000 threads=1,2,4,8 rounds=10
//   cargo run --release --example ablation -- correctness trials=200
//
// Add --features vartime-prover to measure the variable-time prover (the CSV says
// which mode it was). Pin to one core for the timing tables (see docs/ablasi.md).

mod history;

use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use compliance::hash::compress;
use compliance::level::Level;
use compliance::params::{Params, ShuffleKey};
use compliance::shuffle::{Grid, ShuffleProof};
use history::{ANDI, BUILD, DAY, Spread, history};
use ibc::commitment::{Commitment, random_blinding};
use ibc::params::PublicParams;
use rand_core::{OsRng, RngCore};

const MODE: &str = if cfg!(feature = "vartime-prover") { "vartime" } else { "ct" };

// --- arguments, output --------------------------------------------------------------

fn list(name: &str, default: &[usize]) -> Vec<usize> {
    let key = format!("{name}=");
    std::env::args()
        .find_map(|a| a.strip_prefix(&key).map(str::to_string))
        .map(|v| v.split(',').map(|x| x.parse().unwrap_or_else(|_| panic!("{name}: {x}"))).collect())
        .unwrap_or_else(|| default.to_vec())
}

fn one(name: &str, default: usize) -> usize {
    list(name, &[default])[0]
}

struct Csv(std::fs::File);

impl Csv {
    // The first line is a comment with the commit and time, so a CSV says where it came from.
    fn new(name: &str, columns: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("results").join("ablation");
        std::fs::create_dir_all(&dir).unwrap();
        // tag=xyz in the arguments keeps two runs of one experiment from overwriting each other.
        let tag = std::env::args().find_map(|a| a.strip_prefix("tag=").map(|t| format!("_{t}"))).unwrap_or_default();
        let mut f = std::fs::File::create(dir.join(format!("{name}{tag}_{MODE}.csv"))).unwrap();
        let commit = std::process::Command::new("git")
            .args(["rev-parse", "--short", "HEAD"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        writeln!(f, "# experiment {name}, mode {MODE}, commit {commit}, unix time {now}").unwrap();
        writeln!(f, "{columns}").unwrap();
        Csv(f)
    }
    fn row(&mut self, line: String) {
        writeln!(self.0, "{line}").unwrap();
    }
}

fn median(v: &[f64]) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    let mid = v.len() / 2;
    if v.len() % 2 == 1 { v[mid] } else { (v[mid - 1] + v[mid]) / 2.0 }
}

fn best(v: &[f64]) -> f64 {
    v.iter().copied().fold(f64::MAX, f64::min)
}

fn ms(s: f64) -> String {
    format!("{:.1} ms", s * 1e3)
}

// --- one timed round ---------------------------------------------------------------

struct Run {
    paypay: f64,
    verifier: f64,
    phi: usize,
    proofs: usize,
    n: usize,
    e: u32,
}

// One round from a copy of the history: ask, PayPay answers (timed), verifier decides (timed).
// `extra` domestic records are reported first; `today` is the day of the payment.
fn round(
    base: &(compliance::paypay::PayPay, compliance::verifier::Verifier, compliance::operator::NullifierSet),
    level: Level,
    today: u32,
    extra: usize,
) -> Run {
    let (mut p, mut v, mut set) = (base.0.clone().with_level(level), base.1.clone().with_level(level), base.2.clone());
    for _ in 0..extra {
        p.record_domestic(ANDI, 100, today - 1);
    }
    let req = v.ask(p.issue_tid(ANDI), 100, today);
    let t = Instant::now();
    let pkg = p.respond(&req, today).expect("PayPay answers");
    let paypay = t.elapsed().as_secs_f64();
    let t = Instant::now();
    assert!(v.decide(&mut set, &req.x.round_id, &pkg).is_ok(), "{level:?} rejected");
    let verifier = t.elapsed().as_secs_f64();
    Run { paypay, verifier, phi: pkg.size_bytes(), proofs: pkg.proofs.size_bytes(), n: pkg.data.n(), e: pkg.data.e }
}

fn summary(label: &str, runs: &[Run]) {
    let (p, v): (Vec<f64>, Vec<f64>) = runs.iter().map(|r| (r.paypay, r.verifier)).unzip();
    let last = runs.last().unwrap();
    println!(
        "{label:<28} N={:<6} e={:<5} PayPay {} ({})  verifier {} ({})  Phi {:.1} KB  proofs {:.1} KB",
        last.n, last.e, ms(median(&p)), ms(best(&p)), ms(median(&v)), ms(best(&v)),
        last.phi as f64 / 1024.0, last.proofs as f64 / 1024.0
    );
}

const RUN_COLUMNS: &str = "param,value,level,run,n,e,paypay_s,verifier_s,phi_bytes,proofs_bytes";

fn run_row(param: &str, value: usize, level: Level, i: usize, r: &Run) -> String {
    format!("{param},{value},{level:?},{i},{},{},{:.9},{:.9},{},{}", r.n, r.e, r.paypay, r.verifier, r.phi, r.proofs)
}

// --- E1, E6: every level at several N ----------------------------------------------

fn levels() {
    let (ns, runs) = (list("n", &[10, 100, 1_000]), one("runs", 20));
    let mut csv = Csv::new("E1_levels", RUN_COLUMNS);
    for n in ns {
        let base = history(n, Spread::Recent, 365);
        let mut all: Vec<Vec<Run>> = Level::ALL.iter().map(|_| Vec::new()).collect();
        for i in 1..=runs {
            eprint!("\rN = {n}: run {i}/{runs}");
            for (level, acc) in Level::ALL.iter().zip(&mut all) {
                let r = round(&base, *level, DAY, 0);
                csv.row(run_row("n", n, *level, i, &r));
                acc.push(r);
            }
        }
        eprintln!();
        for (level, acc) in Level::ALL.iter().zip(&all) {
            summary(&format!("{level:?}"), acc);
        }
    }
}

// --- E3: expired records ------------------------------------------------------------

// The history holds e records ten days before the build day and the rest on it. A
// round `T - 5` days after the build day has them just outside the window, so exactly
// e records go to the tail (e = 0 is the same history with nothing expired).
fn expired() {
    let (n, es, runs) = (one("n", 1_000), list("e", &[0, 1, 10, 100, 500]), one("runs", 20));
    let mut csv = Csv::new("E3_expired", RUN_COLUMNS);
    for e in es {
        let base = history(n, Spread::Expired(e), 365);
        let today = if e == 0 { DAY } else { BUILD + 365 - 5 };
        let mut acc = Vec::new();
        for i in 1..=runs {
            eprint!("\re = {e}: run {i}/{runs}");
            let r = round(&base, Level::LATEST, today, 0);
            assert_eq!(r.e as usize, e, "the history should expire exactly e records");
            csv.row(run_row("e", e, Level::LATEST, i, &r));
            acc.push(r);
        }
        eprintln!();
        summary(&format!("e = {e}"), &acc);
    }
}

// --- E4: new domestic records --------------------------------------------------------

fn domestic() {
    let (n, ks, runs) = (one("n", 1_000), list("k", &[0, 1, 10, 100, 999]), one("runs", 20));
    let base = history(n, Spread::Recent, 365);
    let mut csv = Csv::new("E4_domestic", RUN_COLUMNS);
    for k in ks {
        let mut acc = Vec::new();
        for i in 1..=runs {
            eprint!("\rk = {k}: run {i}/{runs}");
            let r = round(&base, Level::LATEST, DAY, k);
            csv.row(run_row("k", k, Level::LATEST, i, &r));
            acc.push(r);
        }
        eprintln!();
        summary(&format!("k = {k}"), &acc);
    }
}

// --- E5: the period T ----------------------------------------------------------------

// One year of history (the records' dates spread over 365 days), the same list for
// every T; a shorter T pushes the older records into the tail.
fn period() {
    let (n, ts, runs) = (one("n", 1_000), list("t", &[30, 90, 365]), one("runs", 20));
    let mut csv = Csv::new("E5_period", RUN_COLUMNS);
    for t in ts {
        let base = history(n, Spread::Year, t as u32);
        let mut acc = Vec::new();
        for i in 1..=runs {
            eprint!("\rT = {t}: run {i}/{runs}");
            let r = round(&base, Level::LATEST, DAY, 0);
            csv.row(run_row("t", t, Level::LATEST, i, &r));
            acc.push(r);
        }
        eprintln!();
        summary(&format!("T = {t}"), &acc);
    }
}

// --- E2: the shuffle by N and m ------------------------------------------------------

struct Shuffled {
    c_in: Vec<Commitment>,
    d_in: Vec<Commitment>,
    c_out: Vec<Commitment>,
    d_out: Vec<Commitment>,
    perm: Vec<usize>,
    delta: Vec<curve25519_dalek::Scalar>,
    eta: Vec<curve25519_dalek::Scalar>,
}

fn shuffled(pp: &PublicParams, n: usize) -> Shuffled {
    let c_in: Vec<Commitment> = (0..n).map(|_| Commitment(random_blinding() * pp.g_val + random_blinding() * pp.g_iden)).collect();
    let d_in: Vec<Commitment> = (0..n).map(|_| Commitment(random_blinding() * pp.g_val)).collect();
    let mut perm: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        perm.swap(i, (OsRng.next_u64() % (i as u64 + 1)) as usize);
    }
    let delta: Vec<_> = (0..n).map(|_| random_blinding()).collect();
    let eta: Vec<_> = (0..n).map(|_| random_blinding()).collect();
    let c_out = (0..n).map(|j| Commitment(c_in[perm[j]].0 + delta[j] * pp.g_ran)).collect();
    let d_out = (0..n).map(|j| Commitment(d_in[perm[j]].0 + eta[j] * pp.g_ran)).collect();
    Shuffled { c_in, d_in, c_out, d_out, perm, delta, eta }
}

fn shuffle() {
    let (ns, ms_, runs) = (list("n", &[100, 1_000]), list("m", &[1, 4, 8, 16, 32]), one("runs", 10));
    let pp = Params::setup().pp;
    let ctx: &[u8] = b"round-000001";
    let mut csv = Csv::new("E2_shuffle", "n,m,grid_n,run,prove_s,verify_s,proof_bytes");
    for n in ns {
        let s = shuffled(&pp, n);
        let enc = [compress(&s.c_in), compress(&s.d_in), compress(&s.c_out), compress(&s.d_out)];
        for &m in &ms_ {
            if n / m < 2 {
                continue;
            }
            let grid = Grid::with_rows(n, m);
            let key = ShuffleKey::new(&pp, grid.n);
            let (mut prove, mut verify) = (Vec::new(), Vec::new());
            let mut size = 0;
            for i in 1..=runs {
                eprint!("\rshuffle N = {n}, m = {m}: run {i}/{runs}");
                let t = Instant::now();
                let p = ShuffleProof::prove(&key, &pp, grid, &s.c_in, &s.d_in, &s.c_out, &s.d_out, enc.each_ref().map(Vec::as_slice), &s.perm, &s.delta, &s.eta, ctx, Level::LATEST);
                let tp = t.elapsed().as_secs_f64();
                let t = Instant::now();
                assert!(p.verify(&key, &pp, grid, &s.c_in, &s.d_in, &s.c_out, &s.d_out, enc.each_ref().map(Vec::as_slice), ctx, Level::LATEST));
                let tv = t.elapsed().as_secs_f64();
                size = p.size_bytes();
                csv.row(format!("{n},{m},{},{i},{tp:.9},{tv:.9},{size}", grid.n));
                prove.push(tp);
                verify.push(tv);
            }
            eprintln!();
            println!("shuffle N={n:<6} m={m:<3} grid {}x{:<5} prove {} ({})  verify {}  proof {:.1} KB", grid.m, grid.n, ms(median(&prove)), ms(best(&prove)), ms(median(&verify)), size as f64 / 1024.0);
        }
    }
}

// --- E8: throughput and latency ------------------------------------------------------

// Every thread answers its own Andi: its own copy of the history, PayPay and verifier,
// so the threads do not wait for each other. The shared nullifier set (one atomic insert
// per round) is not part of this measurement; operator.rs tests its concurrency.
fn throughput() {
    let (ns, threads, rounds) = (list("n", &[100, 1_000]), list("threads", &[1, 2, 4, 8]), one("rounds", 10));
    let mut csv = Csv::new("E8_throughput", "n,threads,wall_s,rounds,tps,lat_p50_s,lat_p95_s,lat_max_s");
    for n in ns {
        let base = history(n, Spread::Recent, 365);
        for &t in &threads {
            // Copies are made before the clock starts.
            let mut jobs: Vec<Vec<_>> = (0..t).map(|_| (0..rounds).map(|_| (base.0.clone(), base.1.clone(), base.2.clone())).collect()).collect();
            let barrier = std::sync::Barrier::new(t + 1);
            let (wall, mut lats) = std::thread::scope(|s| {
                let handles: Vec<_> = jobs
                    .iter_mut()
                    .map(|mine| {
                        let barrier = &barrier;
                        s.spawn(move || {
                            barrier.wait();
                            let mut lat = Vec::new();
                            for (p, v, set) in mine.iter_mut() {
                                let t0 = Instant::now();
                                let req = v.ask(p.issue_tid(ANDI), 100, DAY);
                                let pkg = p.respond(&req, DAY).expect("PayPay answers");
                                assert!(v.decide(set, &req.x.round_id, &pkg).is_ok());
                                lat.push(t0.elapsed().as_secs_f64());
                            }
                            lat
                        })
                    })
                    .collect();
                barrier.wait();
                let start = Instant::now();
                let lats: Vec<f64> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
                (start.elapsed().as_secs_f64(), lats)
            });
            lats.sort_by(f64::total_cmp);
            let total = lats.len();
            let pick = |q: f64| lats[((total as f64 * q) as usize).min(total - 1)];
            let tps = total as f64 / wall;
            csv.row(format!("{n},{t},{wall:.6},{total},{tps:.3},{:.9},{:.9},{:.9}", pick(0.5), pick(0.95), lats[total - 1]));
            println!("N={n:<6} threads={t:<3} {total} rounds in {wall:.2} s = {tps:.1} rounds/s   latency p50 {} p95 {} max {}", ms(pick(0.5)), ms(pick(0.95)), ms(lats[total - 1]));
        }
    }
}

// --- E9: correctness -----------------------------------------------------------------

mod correctness;

fn main() {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    match cmd.as_str() {
        "levels" => levels(),
        "expired" => expired(),
        "domestic" => domestic(),
        "period" => period(),
        "shuffle" => shuffle(),
        "throughput" => throughput(),
        "correctness" => correctness::run(one("trials", 200)),
        _ => eprintln!("usage: ablation <levels|expired|domestic|period|shuffle|throughput|correctness> [name=v1,v2 ...]"),
    }
}
