// A live demo of the Advanced method: one payment story that runs every protocol on
// the real library. Honest proofs must be ACCEPTED and every cheat REJECTED; if any
// verdict comes out otherwise, the demo says so and exits with code 1.
//
//   cargo run --release --example demo              run straight through
//   cargo run --release --example demo -- --step    pause after each scene (presenting)
//   add --plain, or set NO_COLOR, if the terminal prints escape codes

use std::hint::black_box;
use std::io::{self, Write};
use std::time::Instant;

use curve25519_dalek::Scalar;
use rand_core::{OsRng, RngCore};

use ibc::batchver::{BatchItem, batch_verify};
use ibc::commitment::{Commitment, Opening, commit, random_blinding};
use ibc::fulleq::FullEqProof;
use ibc::ideq::IdEqProof;
use ibc::mideq::MIDEqProof;
use ibc::params::{PublicParams, hash_identity, value_to_scalar};
use ibc::sigma::SigmaProof;
use ibc::txver::TxVerProof;
use ibc::veq::VEqProof;

// The Setup test vectors (CLAUDE.md, guide step 01).
const VECTORS: [&str; 3] = [
    "d47874bc8ca4f558116fa93fbb51474c6c39d165f423f7b54625e5b071321201",
    "daabecbf093fc1ec0e2b40f600b84736df9519276cb431697652bc872c9e525f",
    "7a2cd623b6bdf05f52998960fe69d6d94d860cdc519e9a857ed725fa49116a73",
];

use Kind::{Cheat, Check, Honest};

const POINT: usize = 32;
const SCALAR: usize = 32;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut demo = Demo {
        step: args.iter().any(|a| a == "--step"),
        color: !args.iter().any(|a| a == "--plain") && std::env::var_os("NO_COLOR").is_none(),
        scene: 0,
        honest: (0, 0),
        cheats: (0, 0),
        wrong: Vec::new(),
    };
    if cfg!(debug_assertions) {
        println!("{}", demo.dim("(debug build: timings are far slower than --release)"));
    }

    let pp = setup(&mut demo);
    let alice = hash_identity(b"alice");
    let mallory = hash_identity(b"mallory");
    let (c_ref, o_ref) = registration(&mut demo, &pp, alice);
    let (c_tx, o_tx) = payment(&mut demo, &pp, (c_ref, o_ref), mallory);
    sender_and_receiver(&mut demo, &pp, o_tx);
    rerandomised_copy(&mut demo, &pp, (c_tx, o_tx));
    audit(&mut demo, &pp, alice, mallory);
    batch(&mut demo, &pp);
    demo.summary();
}

// ---- scenes ---------------------------------------------------------------------

fn setup(d: &mut Demo) -> PublicParams {
    d.scene(
        "Setup",
        "Three public generators, each hashed onto the curve from a fixed label.\n\
         Anyone can recompute them, and nobody knows a relation between them.",
    );
    let pp = PublicParams::setup();
    let names = ["g_iden", "g_val", "g_ran"];
    let labels = ["IBC/v1/gen/iden", "IBC/v1/gen/val", "IBC/v1/gen/ran"];
    for ((name, label), bytes) in names.iter().zip(labels).zip(pp.to_bytes()) {
        d.show(name, format!("{}   hash of \"{label}\"", short(&bytes)));
    }
    let matches = pp.to_bytes().iter().zip(VECTORS).all(|(b, v)| hex(b) == v);
    println!();
    d.verdict(Check, matches, true, "the generators match the published test vectors");
    pp
}

fn registration(d: &mut Demo, pp: &PublicParams, alice: Scalar) -> (Commitment, Opening) {
    d.scene(
        "Registration",
        "Alice opens her wallet. At KYC the wallet provider commits to her identity:\n\
         c_ref = Commit(id = alice, v = 0, r). It keeps the opening (id, v, r) secret.",
    );
    let o_ref = Opening { id: alice, val: value_to_scalar(0), blinding: random_blinding() };
    let c_ref = commit(pp, &o_ref);
    let again = commit(pp, &Opening { blinding: random_blinding(), ..o_ref });
    d.show("c_ref", format!("{}   32 B", short(&c_ref.to_bytes())));
    d.show("again", format!("{}   same id and v, fresh r: looks unrelated", short(&again.to_bytes())));
    println!();
    println!("  {}", d.dim("In a real system the registering authority signs c_ref (not modelled here)."));
    (c_ref, o_ref)
}

fn payment(
    d: &mut Demo,
    pp: &PublicParams,
    (c_ref, o_ref): (Commitment, Opening),
    mallory: Scalar,
) -> (Commitment, Opening) {
    d.scene(
        "A payment: Π.TxVer",
        "Alice pays 1,500. Her wallet provider (the prover) sends the payment network\n\
         (the verifier) a new commitment c_tx, the declared amount v' = 1,500, and one\n\
         Π.TxVer proof that c_tx has c_ref's identity AND holds exactly v'.\n\
         The network never sees Alice's identity or the randomness.",
    );
    let ctx: &[u8] = b"tx-000001";
    let v = value_to_scalar(1_500);
    let o_tx = Opening { id: o_ref.id, val: v, blinding: random_blinding() };
    let c_tx = commit(pp, &o_tx);
    let proof = TxVerProof::prove(pp, &c_ref, &c_tx, v, &o_ref, &o_tx, ctx);

    let prove_ms = mean_ms(200, || {
        black_box(TxVerProof::prove(pp, &c_ref, &c_tx, v, &o_ref, &o_tx, ctx));
    });
    let verify_ms = mean_ms(200, || {
        black_box(proof.verify(pp, &c_ref, &c_tx, v, ctx));
    });
    d.show("c_tx", format!("{}   32 B", short(&c_tx.to_bytes())));
    d.show("proof", format!("{} B   (t1, t2, z_val, z_1, z_iden, z_2)", 2 * POINT + 4 * SCALAR));
    d.show("time", format!("prove {prove_ms:.3} ms · verify {verify_ms:.3} ms   (mean of 200 runs)"));
    println!();

    d.verdict(Honest, proof.verify(pp, &c_ref, &c_tx, v, ctx), true, "Alice's proof for tx-000001, v' = 1,500");
    d.verdict(
        Cheat,
        proof.verify(pp, &c_ref, &c_tx, value_to_scalar(1_600), ctx),
        false,
        "the same proof, with the amount changed to 1,600 in transit",
    );
    d.verdict(
        Cheat,
        proof.verify(pp, &c_ref, &c_tx, v, b"tx-000002"),
        false,
        "the same proof, replayed for another transaction (tx-000002)",
    );
    let o_mal = Opening { id: mallory, val: v, blinding: random_blinding() };
    let c_mal = commit(pp, &o_mal);
    let forged = TxVerProof::prove(pp, &c_ref, &c_mal, v, &o_ref, &o_mal, ctx);
    d.verdict(
        Cheat,
        forged.verify(pp, &c_ref, &c_mal, v, ctx),
        false,
        "Mallory's payment, presented as Alice's",
    );
    (c_tx, o_tx)
}

fn sender_and_receiver(d: &mut Demo, pp: &PublicParams, o_send: Opening) {
    d.scene(
        "Sender and receiver agree: Π.VEq",
        "The sending side records the payment under Alice (c_send); the receiving side\n\
         records it under the merchant, Bob (c_recv). Π.VEq shows both records hold the\n\
         same amount, without revealing the amount.",
    );
    let ctx: &[u8] = b"tx-000001";
    let bob = hash_identity(b"bob");
    let c_send = commit(pp, &o_send);
    let o_recv = Opening { id: bob, val: o_send.val, blinding: random_blinding() };
    let c_recv = commit(pp, &o_recv);
    let proof = VEqProof::prove(pp, &c_send, &c_recv, &o_send, &o_recv, ctx);
    d.show("c_send", format!("{}   (= c_tx from scene 3)", short(&c_send.to_bytes())));
    d.show("c_recv", short(&c_recv.to_bytes()));
    d.show("proof", format!("{} B", sigma_size(&proof.0)));
    println!();

    d.verdict(Honest, proof.verify(pp, &c_send, &c_recv, ctx), true, "both records hold the same hidden amount");
    let o_short = Opening { val: value_to_scalar(1_450), ..o_recv };
    let c_short = commit(pp, &o_short);
    let bad = VEqProof::prove(pp, &c_send, &c_short, &o_send, &o_short, ctx);
    d.verdict(Cheat, bad.verify(pp, &c_send, &c_short, ctx), false, "the receiving side recorded 1,450 instead");
}

fn rerandomised_copy(d: &mut Demo, pp: &PublicParams, (c_tx, o_tx): (Commitment, Opening)) {
    d.scene(
        "A re-randomised copy: Π.FullEq",
        "Before passing c_tx on, the wallet provider re-randomises it: same identity,\n\
         same amount, fresh randomness. The copy cannot be linked to c_tx by looking at\n\
         it, and a 64-byte Π.FullEq proof shows it is the same payment.",
    );
    let ctx: &[u8] = b"tx-000001";
    let o_copy = Opening { blinding: o_tx.blinding + random_blinding(), ..o_tx };
    let c_copy = commit(pp, &o_copy);
    let proof = FullEqProof::prove(pp, &c_tx, &c_copy, &o_tx, &o_copy, ctx);
    d.show("c_tx", short(&c_tx.to_bytes()));
    d.show("copy", format!("{}   = c_tx + s·g_ran for a random s", short(&c_copy.to_bytes())));
    d.show("proof", format!("{} B", sigma_size(&proof.0)));
    println!();

    d.verdict(Honest, proof.verify(pp, &c_tx, &c_copy, ctx), true, "the copy holds the same identity and amount");
    let o_fake = Opening { val: value_to_scalar(1_600), ..o_copy };
    let c_fake = commit(pp, &o_fake);
    let bad = FullEqProof::prove(pp, &c_tx, &c_fake, &o_tx, &o_fake, ctx);
    d.verdict(Cheat, bad.verify(pp, &c_tx, &c_fake, ctx), false, "a \"copy\" whose amount was changed to 1,600");
}

fn audit(d: &mut Demo, pp: &PublicParams, alice: Scalar, mallory: Scalar) {
    d.scene(
        "An audit: Π.MIDEq",
        "A regulator asks: were these payments all made by one user? One Π.MIDEq proof\n\
         answers for all of them at once, in 96 bytes, without saying who the user is.",
    );
    let ctx: &[u8] = b"audit-0001";
    let amounts = [1_500u64, 320, 7_800, 45, 2_100];
    let os: Vec<Opening> = amounts.iter().map(|&a| opening(alice, a)).collect();
    let cs: Vec<Commitment> = os.iter().map(|o| commit(pp, o)).collect();
    let proof = MIDEqProof::prove(pp, &cs, &os, ctx);
    let list: Vec<String> = amounts.iter().map(|&a| thousands(a as usize)).collect();
    d.show("payments", format!("{}   ({} commitments)", list.join(" · "), cs.len()));
    d.show("proof", format!("{} B   ({} separate Π.IDEq proofs: {} B)", sigma_size(&proof.0), cs.len() - 1, 96 * (cs.len() - 1)));
    println!();

    d.verdict(Honest, proof.verify(pp, &cs, ctx), true, "all 5 payments were made by the same user");
    d.verdict(Cheat, proof.verify(pp, &cs, b"audit-0002"), false, "the same proof, replayed for another audit");
    let mut os_bad = os.clone();
    os_bad[3].id = mallory;
    let cs_bad: Vec<Commitment> = os_bad.iter().map(|o| commit(pp, o)).collect();
    let bad = MIDEqProof::prove(pp, &cs_bad, &os_bad, ctx);
    d.verdict(Cheat, bad.verify(pp, &cs_bad, ctx), false, "payment 4 was really made by Mallory");

    // The same audit over 1,000 payments, against 999 separate Pi.IDEq proofs.
    let n = 1_000;
    let os: Vec<Opening> = (0..n).map(|_| opening(alice, OsRng.next_u64() % 10_000)).collect();
    let cs: Vec<Commitment> = os.iter().map(|o| commit(pp, o)).collect();
    let (proof, m_prove) = timed(|| MIDEqProof::prove(pp, &cs, &os, ctx));
    let (m_ok, m_verify) = timed(|| proof.verify(pp, &cs, ctx));
    let (basic, b_prove) = timed(|| {
        (1..n).map(|i| IdEqProof::prove(pp, &cs[0], &cs[i], &os[0], &os[i], ctx)).collect::<Vec<_>>()
    });
    let (b_ok, b_verify) = timed(|| basic.iter().enumerate().all(|(k, q)| q.verify(pp, &cs[0], &cs[k + 1], ctx)));

    println!();
    println!("  The same audit over {} payments:", thousands(n));
    println!("  {:<10}{:>14}{:>18}", "", "one Π.MIDEq", format!("{} Π.IDEq", thousands(n - 1)));
    println!("  {:<10}{:>14}{:>18}", "size", format!("{} B", sigma_size(&proof.0)), format!("{} B", thousands(96 * (n - 1))));
    println!("  {:<10}{:>14}{:>18}", "prove", format!("{m_prove:.1} ms"), format!("{b_prove:.1} ms"));
    println!("  {:<10}{:>14}{:>18}", "verify", format!("{m_verify:.1} ms"), format!("{b_verify:.1} ms"));
    println!();
    d.verdict(Honest, m_ok, true, "all 1,000 payments were made by the same user (one Π.MIDEq)");
    d.verdict(Honest, b_ok, true, "the same, as 999 separate Π.IDEq proofs");
}

fn batch(d: &mut Demo, pp: &PublicParams) {
    d.scene(
        "Checking many proofs at once: BatchVer",
        "A regulator receives 1,000 Π.IDEq proofs, one per transaction, from many users.\n\
         BatchVer checks them all with one multi-scalar multiplication (MSM) over 2,002\n\
         points, instead of 1,000 separate checks.",
    );
    let m = 1_000;
    let ctxs: Vec<String> = (1..=m).map(|j| format!("tx-{j:06}")).collect();
    let mut items: Vec<BatchItem> = ctxs.iter().map(|c| ideq_item(pp, c.as_bytes(), true)).collect();

    let (one_ok, one_ms) = timed(|| items.iter().all(|it| it.proof.verify(pp, &it.c0, &it.c1, it.ctx)));
    let (batch_ok, batch_ms) = timed(|| batch_verify(pp, &items));
    d.show("one by one", format!("{one_ms:>6.1} ms   ({} separate checks)", thousands(m)));
    d.show("BatchVer", format!("{batch_ms:>6.1} ms   (one MSM)"));
    println!();
    d.verdict(Honest, one_ok, true, "all 1,000 proofs, checked one by one");
    d.verdict(Honest, batch_ok, true, "all 1,000 proofs, checked as one batch");

    let hidden = (OsRng.next_u32() as usize) % m;
    items[hidden] = ideq_item(pp, ctxs[hidden].as_bytes(), false);
    d.verdict(
        Cheat,
        batch_verify(pp, &items),
        false,
        &format!("the batch with one false proof hidden at position {}", hidden + 1),
    );
    println!("  {}", d.dim("A failed batch does not say which proof is bad, so fall back to one by one:"));
    let found = items.iter().position(|it| !it.proof.verify(pp, &it.c0, &it.c1, it.ctx));
    d.verdict(
        Check,
        found == Some(hidden),
        true,
        &format!("checking one by one finds it at position {}", found.map_or(0, |k| k + 1)),
    );
}

// ---- output ---------------------------------------------------------------------

// What the verifier is shown: an honest proof (must ACCEPT), a cheat (must REJECT),
// or a plain fact about the run (must hold).
#[derive(Clone, Copy)]
enum Kind {
    Honest,
    Cheat,
    Check,
}

struct Demo {
    step: bool,
    color: bool,
    scene: usize,
    honest: (usize, usize), // (as expected, total)
    cheats: (usize, usize),
    wrong: Vec<String>,
}

impl Demo {
    fn scene(&mut self, title: &str, story: &str) {
        if self.scene > 0 {
            self.pause();
        }
        self.scene += 1;
        let head = format!("── {} · {title} ", self.scene);
        let rule = "─".repeat(80usize.saturating_sub(head.chars().count()));
        println!("\n{}\n{story}\n", self.paint("1", &format!("{head}{rule}")));
    }

    fn show(&self, label: &str, value: impl std::fmt::Display) {
        println!("  {label:<11}{value}");
    }

    // Print one verdict. `expected` is what a correct verifier must say.
    fn verdict(&mut self, kind: Kind, accepted: bool, expected: bool, what: &str) {
        let right = accepted == expected;
        let (label, tally) = match kind {
            Honest => ("honest", Some(&mut self.honest)),
            Cheat => ("cheat", Some(&mut self.cheats)),
            Check => ("check", None),
        };
        if let Some((ok, total)) = tally {
            *ok += usize::from(right);
            *total += 1;
        }
        let word = match (kind, accepted) {
            (Check, true) => self.paint("32", "OK    "),
            (Check, false) => self.paint("31", "FAILED"),
            (_, true) => self.paint("32", "ACCEPT"),
            (_, false) => self.paint("31", "REJECT"),
        };
        let flag = if right { String::new() } else { self.paint("1;31", "   <-- NOT THE EXPECTED VERDICT") };
        if !right {
            self.wrong.push(what.to_string());
        }
        println!("  {label:<8}{word}  {what}{flag}");
    }

    fn pause(&self) {
        if self.step {
            print!("{}", self.dim("\n  [Enter] next scene "));
            io::stdout().flush().ok();
            io::stdin().read_line(&mut String::new()).ok();
        }
    }

    fn summary(&mut self) {
        self.pause();
        let rule = "─".repeat(69);
        println!("\n{}", self.paint("1", &format!("── Summary {rule}")));
        println!("  honest proofs accepted:  {} of {}", self.honest.0, self.honest.1);
        println!("  cheats rejected:         {} of {}", self.cheats.0, self.cheats.1);
        println!("  {}", self.dim("Times are from this run on this machine. The reference numbers are in"));
        println!("  {}", self.dim("results/, measured with criterion and a pinned clock."));
        if self.wrong.is_empty() {
            println!("\n  {}", self.paint("32", "Every verdict was the expected one."));
        } else {
            println!("\n  {}", self.paint("1;31", "Unexpected verdicts:"));
            for w in &self.wrong {
                println!("    - {w}");
            }
            std::process::exit(1);
        }
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }

    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
}

// ---- helpers --------------------------------------------------------------------

fn opening(id: Scalar, amount: u64) -> Opening {
    Opening { id, val: value_to_scalar(amount), blinding: random_blinding() }
}

// One Pi.IDEq proof for the batch: c0 and c1 from one user, or (false) from two.
fn ideq_item<'a>(pp: &PublicParams, ctx: &'a [u8], same_user: bool) -> BatchItem<'a> {
    let id = Scalar::random(&mut OsRng);
    let other = if same_user { id } else { Scalar::random(&mut OsRng) };
    let (o0, o1) = (opening(id, OsRng.next_u64() % 10_000), opening(other, OsRng.next_u64() % 10_000));
    let (c0, c1) = (commit(pp, &o0), commit(pp, &o1));
    BatchItem { c0, c1, ctx, proof: IdEqProof::prove(pp, &c0, &c1, &o0, &o1, ctx) }
}

fn sigma_size(p: &SigmaProof) -> usize {
    POINT + SCALAR * p.z.len()
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed().as_secs_f64() * 1e3)
}

fn mean_ms(runs: u32, mut f: impl FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..runs {
        f();
    }
    start.elapsed().as_secs_f64() * 1e3 / f64::from(runs)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// The first 8 bytes, enough to see that two values differ.
fn short(bytes: &[u8; 32]) -> String {
    format!("{}…", hex(&bytes[..8]))
}

fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}
