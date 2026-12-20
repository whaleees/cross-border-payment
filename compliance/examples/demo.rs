// A live demo of the whole integration: Kresna's IBC proofs and Azka's shuffle and
// sliding-window limit check, run together as real rounds between PayPay (prover),
// two verifiers (Alipay+ in Singapore, a Thai verifier) and the operator. Andi's
// story follows tests/story.rs; two other users pay alongside him, so PayPay holds
// several users' commitments.
//
// Every payment of Andi's is shown in two steps: first the verifier audits his whole
// history (every check of G6), and only if that passes is the payment approved (G7).
// Honest rounds must be APPROVED and every cheat REJECTED; if any verdict comes out
// otherwise, the demo says so and exits with code 1.
//
//   cargo run --release --example demo              run straight through
//   cargo run --release --example demo -- --step    pause after each scene (presenting)
//   add --plain, or set NO_COLOR, if the terminal prints escape codes

use std::collections::HashMap;
use std::io::{self, Write};
use std::time::Instant;

use compliance::operator::Operator;
use compliance::package::{Package, Start};
use compliance::params::{PERIOD_DAYS, Params, window_start};
use compliance::paypay::{PayPay, Refusal, User};
use compliance::request::Request;
use compliance::state_token::StateToken;
use compliance::verifier::{Approved, Rejection, Verifier};
use ed25519_dalek::SigningKey;
use ibc::commitment::{Commitment, Opening, commit, random_blinding};
use ibc::mideq::MIDEqProof;
use ibc::params::{hash_identity, value_to_scalar};
use rand_core::{OsRng, RngCore};

use Kind::{Cheat, Check, Honest};

// The Setup test vectors (CLAUDE.md, guide step 01).
const VECTORS: [&str; 3] = [
    "d47874bc8ca4f558116fa93fbb51474c6c39d165f423f7b54625e5b071321201",
    "daabecbf093fc1ec0e2b40f600b84736df9519276cb431697652bc872c9e525f",
    "7a2cd623b6bdf05f52998960fe69d6d94d860cdc519e9a857ed725fa49116a73",
];

const SINGAPORE: u32 = 1;
const THAILAND: u32 = 2;
const SG_LIMIT: u64 = 500_000; // B = S$5,000, in SGD cents
const TH_LIMIT: u64 = 300_000; // B = S$3,000

const ANDI: User = 1;
const BUDI: User = 2;
const CITRA: User = 3;
const USERS: [User; 3] = [ANDI, BUDI, CITRA];

// UTC day numbers of Andi's story (tests/story.rs).
const JAN_2026: u32 = 20_468; // A1  S$100 in Singapore, first payment
const FEB_2026: u32 = 20_494; // J1  S$30 domestic, Japan
const MAR_2026: u32 = 20_517; // T1  S$200 in Thailand
const JUN_2026: u32 = 20_624; // A2  S$50 in Singapore
const FEB_2027: u32 = 20_869; // A3  S$40 in Singapore: A1 and J1 have expired

struct World {
    op: Operator,
    sk_sg: SigningKey,
    alipay: Verifier,
    thailand: Verifier,
    paypay: PayPay,
    domestic: HashMap<User, Vec<(u64, u32)>>, // reported to PayPay, not yet in a round
}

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

    let mut w = setup(&mut demo);
    let jan = first_payment(&mut demo, &mut w);
    february(&mut demo, &mut w);
    thailand(&mut demo, &mut w);
    june(&mut demo, &mut w, &jan);
    a_year_later(&mut demo, &mut w);
    double_spend(&mut demo, &mut w);
    scaling(&mut demo);
    demo.summary();
}

// ---- scenes ---------------------------------------------------------------------

fn setup(d: &mut Demo) -> World {
    d.scene(
        "Setup: one set of public parameters, three users",
        "Every generator in the round comes from IBC's hash-to-group: the three IBC\n\
         generators, plus the extra ones the compliance layer derives from them (the\n\
         registration tag, the shuffle's key). The operator signs a registry: the window\n\
         T and each verifier's key and limit B. PayPay registers its users.",
    );
    let params = Params::setup();
    let names = ["g_iden", "g_val", "g_ran"];
    for (name, bytes) in names.iter().zip(params.pp.to_bytes()) {
        d.show(name, format!("{}   IBC Setup", short(&bytes)));
    }
    d.show("g_tag", format!("{}   derive_generators(\"tag\")", short(&params.g_tag.compress().to_bytes())));
    let matches = params.pp.to_bytes().iter().zip(VECTORS).all(|(b, v)| hex(b) == v);

    let (sk_sg, sk_th) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
    let mut op = Operator::new();
    op.register(SINGAPORE, sk_sg.verifying_key(), SG_LIMIT);
    op.register(THAILAND, sk_th.verifying_key(), TH_LIMIT);
    let signed = op.publish();
    println!();
    d.show("registry", format!("T = {PERIOD_DAYS} days · Singapore B = {} · Thailand B = {}", sgd(SG_LIMIT), sgd(TH_LIMIT)));
    println!();

    d.verdict(Check, matches, true, "the IBC generators match the published test vectors");
    let alipay = Verifier::new(SINGAPORE, sk_sg.clone(), &signed, &op.public_key()).unwrap();
    let thailand = Verifier::new(THAILAND, sk_th, &signed, &op.public_key()).unwrap();
    let mut paypay = PayPay::new(&signed, &op.public_key()).unwrap();
    d.verdict(Check, true, true, "PayPay and both verifiers accept the operator-signed registry");

    let mut forged = signed.clone();
    forged.registry.verifiers[0].limit = 1_000;
    d.verdict(
        Cheat,
        PayPay::new(&forged, &op.public_key()).is_some(),
        false,
        "a registry with Singapore's limit rewritten to S$10 (to probe a user's total)",
    );

    paypay.register(ANDI, b"Andi, passport TR0001234");
    paypay.register(BUDI, b"Budi, passport TR0005678");
    paypay.register(CITRA, b"Citra, passport TR0009012");
    println!();
    println!("  {}", d.dim("PayPay registers Andi, Budi and Citra: id = hash(PayPay's key || KYC data)."));
    println!("  {}", d.dim("Only PayPay knows each id. We follow Andi; the other two pay alongside him."));
    World { op, sk_sg, alipay, thailand, paypay, domestic: HashMap::new() }
}

fn first_payment(d: &mut Demo, w: &mut World) -> Package {
    d.scene(
        "15 Jan 2026 · Andi pays S$100 in Singapore (his first payment)",
        "Alipay+ asks PayPay: \"is this payment, plus everything in the last 365 days,\n\
         under S$5,000?\" It sends a signed request with a fresh tid = Commit(id, 0).\n\
         Andi has no history yet, so the audit checks that he was never registered\n\
         before (his tag), instead of checking old records.",
    );
    let fresh = w.paypay.clone(); // kept to try a second registration later
    let pkg = andi_pays(d, w, SINGAPORE, 10_000, JAN_2026);

    println!("  {}", d.dim("A copy of PayPay from before this round has no token for Andi. Can it"));
    println!("  {}", d.dim("start his history again, empty, to forget what he has spent?"));
    let mut old = fresh;
    let tid = old.issue_tid(ANDI);
    let req = w.thailand.ask(tid, 1_000, JAN_2026 + 1);
    let pkg_old = old.respond(&req, JAN_2026 + 1).expect("PayPay answers");
    let res = w.thailand.decide(&mut w.op.ns, &req.x.round_id, &pkg_old);
    d.rejection(res, "a second \"first payment\" for Andi, at Thailand");

    println!();
    background(d, w, BUDI, SINGAPORE, 25_000, JAN_2026 + 2);
    background(d, w, CITRA, THAILAND, 8_000, JAN_2026 + 5);
    database(d, w);
    pkg
}

fn february(d: &mut Demo, w: &mut World) {
    d.scene(
        "Feb 2026 · Andi spends S$30 at home, in Japan",
        "A domestic payment. No verifier is involved: PayPay commits to it,\n\
         c = Commit(id, v), d = Commit(day), and it joins Andi's history at his next\n\
         cross-border round, where it is audited with the rest.",
    );
    domestic_payment(w, ANDI, 3_000, FEB_2026);
    d.show("PayPay", format!("records J1 {} on {} for Andi", sgd(3_000), date(FEB_2026)));
    println!();
    domestic_payment(w, BUDI, 4_000, FEB_2026 + 3);
    println!("  {}", d.dim(&format!("meanwhile  Budi spends {} at home on {}", sgd(4_000), date(FEB_2026 + 3))));
    background(d, w, BUDI, THAILAND, 12_000, FEB_2026 + 10);
    database(d, w);
}

fn thailand(d: &mut Demo, w: &mut World) {
    d.scene(
        "5 Mar 2026 · Andi pays S$200 in Thailand",
        "Now Andi has a history: the list Singapore signed in January and the domestic\n\
         record from Japan. Before Thailand approves the payment, it audits that history:\n\
         is it complete and current, is every record Andi's, and is history + S$200\n\
         under S$3,000?",
    );
    println!("  {}", d.dim("First, cheats a dishonest PayPay might try. Each is caught by the audit:"));
    let res = tampered(w, THAILAND, 20_000, MAR_2026, |p| {
        if let Start::Token { c_old, d_old, .. } = &mut p.data.start {
            c_old.pop();
            d_old.pop();
        }
    });
    d.rejection(res, "leave the S$100 Singapore payment out of the history");

    // Budi's record, as PayPay holds it, in place of Andi's domestic one.
    let budi = w.paypay.list(BUDI)[0];
    let res = tampered(w, THAILAND, 20_000, MAR_2026, |p| {
        p.data.c_dom[0] = budi.c;
        p.data.d_dom[0] = budi.d;
    });
    d.rejection(res, "pass off one of Budi's records as Andi's domestic payment");
    let res = tampered(w, THAILAND, 20_000, MAR_2026, |p| p.data.v_s = p.data.c_tx);
    d.rejection(res, "claim a smaller hidden total S");

    let mut copy = w.paypay.clone();
    let (t1, t2) = (copy.issue_tid(ANDI), copy.issue_tid(ANDI));
    let req1 = w.thailand.ask(t1, 20_000, MAR_2026);
    let req2 = w.thailand.ask(t2, 20_000, MAR_2026);
    let pkg1 = copy.respond(&req1, MAR_2026).expect("PayPay answers");
    let res = w.thailand.decide(&mut w.op.ns, &req2.x.round_id, &pkg1);
    // req1 stays open and is never decided: deciding it would approve the honest copy
    // and spend Andi's real token.
    d.rejection(res, "replay a valid package as the answer to another round");

    // A verifier that rewrites its own B to learn something about the user's total.
    let tid = w.paypay.issue_tid(ANDI);
    let probe = Request { tid, v: 20_000, t_now: MAR_2026, period: PERIOD_DAYS, limit: 1_000, round_id: random_id(), kid: SINGAPORE };
    let res = w.paypay.respond(&probe.sign(&w.sk_sg), MAR_2026);
    d.refusal(res.map(|_| ()), "Singapore asks with B = S$10 instead of its registered S$5,000");

    println!("  {}", d.dim("Why BadMIDEq for edits that are not about identity: every proof's ctx carries"));
    println!("  {}", d.dim("stmt, a hash of the whole package and request. Any edit changes stmt, so the"));
    println!("  {}", d.dim("first IBC proof the verifier checks, Π.MIDEq, already fails. Π.MIDEq also"));
    println!("  {}", d.dim("fails on its own when the identities differ, even for a prover with every opening:"));
    mixed_identities(d);

    println!();
    andi_pays(d, w, THAILAND, 20_000, MAR_2026);
}

fn june(d: &mut Demo, w: &mut World, jan: &Package) {
    d.scene(
        "20 Jun 2026 · Andi pays S$50 in Singapore again",
        "Alipay+ saw A1's commitment in January. Every round re-randomises every\n\
         commitment (IBC's ReRand) before shuffling, so it cannot find A1 again, and\n\
         cannot tell Andi's records from anyone else's.",
    );
    background(d, w, CITRA, SINGAPORE, 30_000, JUN_2026 - 20);
    println!();

    let before = w.paypay.clone(); // kept for a rollback attempt
    let pkg = andi_pays(d, w, SINGAPORE, 5_000, JUN_2026);

    let a1 = jan.data.c_tx;
    let olds = pkg.data.c_old();
    d.show("January", format!("A1 was {}", short(&a1.to_bytes())));
    let list: Vec<String> = olds.iter().map(|c| short(&c.to_bytes())).collect();
    d.show("June", format!("old list {}", list.join("  ")));
    d.verdict(Check, !olds.contains(&a1), true, "none of the old commitments is the one Alipay+ saw in January");

    println!();
    println!("  {}", d.dim("A copy of PayPay from before this round still holds Thailand's token, with"));
    println!("  {}", d.dim("the shorter history. Can PayPay roll Andi back to it?"));
    let mut old = before;
    let tid = old.issue_tid(ANDI);
    let req = w.alipay.ask(tid, 1_000, JUN_2026 + 1);
    let pkg_old = old.respond(&req, JUN_2026 + 1).expect("PayPay answers");
    let res = w.alipay.decide(&mut w.op.ns, &req.x.round_id, &pkg_old);
    d.rejection(res, "the old history, with its already-spent token");
    database(d, w);
}

fn a_year_later(d: &mut Demo, w: &mut World) {
    let theta = window_start(FEB_2027, PERIOD_DAYS);
    d.scene(
        "20 Feb 2027 · Andi pays S$40 in Singapore: the window has moved",
        &format!(
            "The window is now {} to {}. A1 (Jan 2026) and J1 (Feb 2026) fall\n\
             outside it. PayPay shuffles them to the tail, and the audit checks with a range\n\
             proof that every tail date is before the window. Alipay+ learns how many\n\
             records expired, not which.",
            date(theta),
            date(FEB_2027)
        ),
    );
    let res = tampered(w, SINGAPORE, 4_000, FEB_2027, |p| p.data.e += 1);
    d.rejection(res, "report a third record as expired, to drop a live amount from S");
    println!();

    let pkg = andi_pays(d, w, SINGAPORE, 4_000, FEB_2027);
    d.verdict(Check, pkg.data.e == 2, true, "exactly A1 and J1 left the window");

    let tid = w.paypay.issue_tid(ANDI);
    let req = w.thailand.ask(tid, 290_000, FEB_2027);
    let res = w.paypay.respond(&req, FEB_2027);
    d.verdict(
        Check,
        res.err() == Some(Refusal::OverLimit),
        true,
        "PayPay refuses S$2,900 at Thailand: S$290 in the window + S$2,900 > S$3,000",
    );
}

fn double_spend(d: &mut Demo, w: &mut World) {
    d.scene(
        "One token, two verifiers at the same moment",
        "PayPay keeps two copies of its state and presents the same token to Singapore\n\
         and Thailand at once. Both audits pass, because neither verifier has recorded\n\
         anything yet. Only the first atomic insert into the operator's nullifier set\n\
         succeeds, so only one payment is approved.",
    );
    let day = FEB_2027 + 1;
    let mut twin = w.paypay.clone();
    let (tid_sg, tid_th) = (w.paypay.issue_tid(ANDI), twin.issue_tid(ANDI));
    let req_sg = w.alipay.ask(tid_sg, 1_000, day);
    let req_th = w.thailand.ask(tid_th, 1_000, day);
    let pkg_sg = w.paypay.respond(&req_sg, day).expect("PayPay answers");
    let pkg_th = twin.respond(&req_th, day).expect("PayPay answers");

    let ok_sg = w.alipay.check(&w.op.ns, &req_sg.x.round_id, &pkg_sg);
    let ok_th = w.thailand.check(&w.op.ns, &req_th.x.round_id, &pkg_th);
    d.verdict(Check, ok_sg.is_ok() && ok_th.is_ok(), true, "both audits pass every check");
    let (Ok(ok_sg), Ok(ok_th)) = (ok_sg, ok_th) else { return };

    let th = w.thailand.finish(&mut w.op.ns, ok_th);
    d.approval(&th, "Thailand records the nullifier first and approves");
    let sg = w.alipay.finish(&mut w.op.ns, ok_sg);
    d.rejection(sg.map(|_| ()), "Singapore, a moment later, with the same token");
    if let Ok(token) = th {
        twin.accept(&req_th.x.round_id, token);
        w.paypay = twin;
    }
    d.show("operator", format!("nullifier set holds {} entries: each user's tag and every spent token", w.op.ns.len()));
}

fn scaling(d: &mut Demo) {
    d.scene(
        "How the audit grows with the history",
        "The same round, with N records in Andi's history (old + domestic + this\n\
         payment). The IBC proofs stay small: Π.MIDEq is 96 B for any N. The shuffle\n\
         grows like √N, and the lists of commitments the verifier must see grow like N.",
    );
    println!("  {:>7}{:>13}{:>13}{:>13}{:>15}", "N", "PayPay", "verifier", "Φ", "IBC proofs");
    for n in [10, 100, 1_000] {
        let (ok, prove, verify, size, ibc) = round_at(n);
        println!(
            "  {:>7}{:>13}{:>13}{:>13}{:>15}",
            thousands(n),
            format!("{prove:.1} ms"),
            format!("{verify:.1} ms"),
            kb(size),
            format!("{ibc} B"),
        );
        if !ok {
            d.verdict(Honest, false, true, &format!("the round at N = {n}"));
        }
    }
    println!();
    println!("  {}", d.dim("One run each; compliance/README.md has criterion medians."));
}

// ---- rounds ---------------------------------------------------------------------

// One payment of Andi's, in the two steps the verifier takes: audit the history
// (G6), then approve (G7). Returns the package the verifier saw.
fn andi_pays(d: &mut Demo, w: &mut World, at: u32, cents: u64, day: u32) -> Package {
    let theta = window_start(day, PERIOD_DAYS);
    d.step(&format!("Step 1 · {} audits Andi's history before the payment", place(at)));
    history(d, w, ANDI, theta);
    d.show("+ new", format!("{}  {:>6}  this payment", date(day), sgd(cents)));
    d.show("window", format!("{} .. {}", date(theta), date(day)));

    let a = audit(w, ANDI, at, cents, day);
    let data = &a.pkg.data;
    let shuffled = if data.n() >= 2 { "shuffled " } else { "" };
    d.show("verifier", format!("sees N = {} {shuffled}commitment pairs, e = {} expired; no id, no amounts, no total", data.n(), data.e));
    d.show("Φ", format!("{} total, of which proofs {}", kb(a.pkg.size_bytes()), kb(a.pkg.proofs.size_bytes())));
    d.show("time", format!("PayPay builds Φ {:.1} ms · verifier audits {:.1} ms", a.respond_ms, a.check_ms));
    println!();
    let mark = if a.result.is_ok() { d.paint("32", "ok") } else { d.paint("31", "--") };
    for (name, bytes, owner, what) in audit_rows(&a.pkg) {
        println!("    {mark}  {name:<15}{bytes:>8}   {owner:<11}{}", d.dim(&what));
    }
    println!();
    d.approval(&a.result, "audit passed: the history is Andi's, complete, current, and under B");

    d.step(&format!("Step 2 · {} approves the payment", place(at)));
    let Audit { pkg, round_id, result, .. } = a;
    let res = match result {
        Ok(ok) => approve(w, ANDI, at, round_id, ok),
        Err(why) => Err(why),
    };
    let recorded = match pkg.data.start {
        Start::Token { .. } => "old token recorded as spent",
        Start::First { .. } => "Andi's tag recorded as registered",
    };
    d.approval(&res, &format!("new state token signed over the new history; {recorded}"));
    println!();
    pkg
}

// A whole round for another user, shown in one line.
fn background(d: &mut Demo, w: &mut World, user: User, at: u32, cents: u64, day: u32) {
    let a = audit(w, user, at, cents, day);
    let n = a.pkg.data.n();
    let Audit { round_id, result, .. } = a;
    let res = result.and_then(|ok| approve(w, user, at, round_id, ok));
    let what = format!("meanwhile  {} pays {} in {} on {}: history of {} audited, approved", name(user), sgd(cents), place(at), date(day), n);
    d.approval(&res, &what);
}

struct Audit {
    pkg: Package,
    round_id: [u8; 32],
    result: Result<Approved, Rejection>,
    respond_ms: f64,
    check_ms: f64,
}

// The verifier asks, PayPay answers with Phi, the verifier audits it (G3-G6).
fn audit(w: &mut World, user: User, at: u32, cents: u64, day: u32) -> Audit {
    let tid = w.paypay.issue_tid(user);
    let verifier = if at == SINGAPORE { &mut w.alipay } else { &mut w.thailand };
    let req = verifier.ask(tid, cents, day);
    let (pkg, respond_ms) = timed(|| w.paypay.respond(&req, day).expect("the user stays under the limit"));
    let (result, check_ms) = timed(|| verifier.check(&w.op.ns, &req.x.round_id, &pkg));
    Audit { pkg, round_id: req.x.round_id, result, respond_ms, check_ms }
}

// The audit passed: the verifier signs the new token and records the old one as spent
// (G7); PayPay keeps the token and the new history.
fn approve(w: &mut World, user: User, at: u32, round_id: [u8; 32], ok: Approved) -> Result<StateToken, Rejection> {
    let verifier = if at == SINGAPORE { &mut w.alipay } else { &mut w.thailand };
    let token = verifier.finish(&mut w.op.ns, ok)?;
    assert!(w.paypay.accept(&round_id, token));
    w.domestic.remove(&user);
    Ok(token)
}

// A round answered by a copy of PayPay whose package is edited before it is sent.
fn tampered(w: &mut World, at: u32, cents: u64, day: u32, edit: impl Fn(&mut Package)) -> Result<(), Rejection> {
    let mut copy = w.paypay.clone();
    let tid = copy.issue_tid(ANDI);
    let verifier = if at == SINGAPORE { &mut w.alipay } else { &mut w.thailand };
    let req = verifier.ask(tid, cents, day);
    let mut pkg = copy.respond(&req, day).expect("PayPay answers");
    edit(&mut pkg);
    verifier.decide(&mut w.op.ns, &req.x.round_id, &pkg).map(|_| ())
}

fn domestic_payment(w: &mut World, user: User, cents: u64, day: u32) {
    w.paypay.record_domestic(user, cents, day);
    w.domestic.entry(user).or_default().push((cents, day));
}

// Pi.MIDEq straight from the IBC crate: three records of one user and one of another.
fn mixed_identities(d: &mut Demo) {
    let pp = Params::setup().pp;
    let (andi, budi) = (hash_identity(b"andi"), hash_identity(b"budi"));
    let opening = |id, cents: u64| Opening { id, val: value_to_scalar(cents), blinding: random_blinding() };
    let ctx: &[u8] = b"audit";
    let mut os = vec![opening(andi, 0), opening(andi, 10_000), opening(andi, 3_000)];
    let cs: Vec<Commitment> = os.iter().map(|o| commit(&pp, o)).collect();
    let honest = MIDEqProof::prove(&pp, &cs, &os, ctx);
    d.verdict(Honest, honest.verify(&pp, &cs, ctx), true, "Π.MIDEq over tid and two of Andi's records");

    os.push(opening(budi, 25_000));
    let cs: Vec<Commitment> = os.iter().map(|o| commit(&pp, o)).collect();
    let mixed = MIDEqProof::prove(&pp, &cs, &os, ctx);
    d.verdict(Cheat, mixed.verify(&pp, &cs, ctx), false, "the same, with one of Budi's records added");
}

// Andi with n - 1 records and a token, then one timed round (as examples/breakdown.rs).
fn round_at(n: usize) -> (bool, f64, f64, usize, usize) {
    let day = 20_741;
    let sk = SigningKey::generate(&mut OsRng);
    let mut op = Operator::new();
    op.register(1, sk.verifying_key(), u64::MAX / 4);
    let signed = op.publish();
    let mut verifier = Verifier::new(1, sk, &signed, &op.public_key()).unwrap();
    let mut paypay = PayPay::new(&signed, &op.public_key()).unwrap();
    paypay.register(ANDI, b"Andi, passport TR0001234");
    for _ in 0..n.saturating_sub(2) {
        paypay.record_domestic(ANDI, 100, day - 1);
    }
    let req = verifier.ask(paypay.issue_tid(ANDI), 100, day - 1);
    let pkg = paypay.respond(&req, day - 1).unwrap();
    let token = verifier.decide(&mut op.ns, &req.x.round_id, &pkg).unwrap();
    paypay.accept(&req.x.round_id, token);

    let req = verifier.ask(paypay.issue_tid(ANDI), 100, day);
    let (pkg, prove) = timed(|| paypay.respond(&req, day).unwrap());
    let (res, verify) = timed(|| verifier.decide(&mut op.ns, &req.x.round_id, &pkg));
    (res.is_ok(), prove, verify, pkg.size_bytes(), ibc_bytes(&pkg))
}

// ---- what is shown --------------------------------------------------------------

// The user's history as PayPay holds it (secret): the signed list and the domestic
// records not yet in a round.
fn history(d: &Demo, w: &World, user: User, theta: u32) {
    let mut rows: Vec<(u32, u64, &str)> = w.paypay.list(user).iter().map(|r| (r.t, r.v, "signed list")).collect();
    if let Some(dom) = w.domestic.get(&user) {
        rows.extend(dom.iter().map(|&(v, t)| (t, v, "domestic, not yet in a round")));
    }
    rows.sort();
    if rows.is_empty() {
        d.show("history", "none yet: first payment, so the audit checks the registration tag");
        return;
    }
    for (i, (t, v, source)) in rows.iter().enumerate() {
        let label = if i == 0 { "history" } else { "" };
        let expired = if *t < theta { "   (outside the window: expires)" } else { "" };
        d.show(label, format!("{}  {:>6}  {source}{expired}", date(*t), sgd(*v)));
    }
}

// How many records PayPay holds for each user.
fn database(d: &Demo, w: &World) {
    let counts: Vec<String> = USERS
        .iter()
        .map(|u| {
            let k = w.paypay.list(*u).len() + w.domestic.get(u).map_or(0, Vec::len);
            format!("{} {k}", name(*u))
        })
        .collect();
    println!();
    d.show("PayPay DB", format!("records per user: {}   (each round uses one user's only)", counts.join(" · ")));
}

// Every check of the audit, in the verifier's order (G6 A-I): the history's start,
// then every proof with its size and whose code it is.
fn audit_rows(pkg: &Package) -> Vec<(String, String, &'static str, String)> {
    let start = match &pkg.data.start {
        Start::Token { token, .. } => format!("old list signed by {}, its token not spent yet", place(token.kid)),
        Start::First { .. } => "Andi's tag is not registered yet".to_string(),
    };
    let mut rows = vec![("history start".to_string(), "—".to_string(), "compliance", start)];
    rows.extend(proof_rows(pkg).into_iter().map(|(n, b, o, w)| (n, format!("{b} B"), o, w)));
    rows
}

// Every proof in the package: name, size, whose code, and what it shows.
fn proof_rows(pkg: &Package) -> Vec<(String, usize, &'static str, String)> {
    let (p, data) = (&pkg.proofs, &pkg.data);
    let sigma = |z: usize| 32 * (1 + z);
    let mut rows = Vec::new();
    if p.tag.is_some() {
        rows.push(("Π.Tag".into(), 128, "compliance", "tid's owner is the owner of the tag".into()));
    }
    if let Some(m) = &p.mideq {
        let k = data.c_old().len() + data.c_dom.len();
        rows.push(("Π.MIDEq".into(), sigma(m.0.z.len()), "IBC", format!("all {k} old/domestic records belong to tid's owner")));
    }
    rows.push(("Π.TxVer".into(), 192, "IBC", "c_tx belongs to tid's owner and holds the asked v".into()));
    rows.push(("Π.FullEq".into(), sigma(p.fulleq.0.z.len()), "IBC", "d_tx is dated today".into()));
    for (j, v) in p.domestic.iter().enumerate() {
        rows.push((format!("Π.VEq dom #{}", j + 1), sigma(v.0.z.len()), "IBC", "bridge: domestic amount to a two-generator copy".into()));
    }
    rows.push(("Π.VEq sum".into(), sigma(p.sum.0.z.len()), "IBC", "bridge: summed history to V_S (Lemma 5)".into()));
    if let Some(s) = &p.shuffle {
        rows.push(("shuffle".into(), s.size_bytes(), "compliance", "outputs = inputs permuted + ReRand, nothing lost".into()));
    }
    if let Some(e) = &p.expiry {
        rows.push(("expiry".into(), e.to_bytes().len(), "compliance", "Bulletproofs: every dropped record is outside the window".into()));
    }
    rows.push(("amounts".into(), p.amounts.to_bytes().len(), "compliance", "Bulletproofs: domestic >= 0, 0 <= S <= B".into()));
    rows
}

fn ibc_bytes(pkg: &Package) -> usize {
    proof_rows(pkg).iter().filter(|r| r.2 == "IBC").map(|r| r.1).sum()
}

fn name(user: User) -> &'static str {
    match user {
        ANDI => "Andi",
        BUDI => "Budi",
        _ => "Citra",
    }
}

fn place(kid: u32) -> &'static str {
    if kid == SINGAPORE { "Singapore" } else { "Thailand" }
}

// ---- output ---------------------------------------------------------------------

// What the demo shows: an honest round (must be APPROVED), a cheat (must be REJECTED),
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
        let rule = "─".repeat(84usize.saturating_sub(head.chars().count()));
        println!("\n{}\n{story}\n", self.paint("1", &format!("{head}{rule}")));
    }

    fn step(&self, title: &str) {
        println!("  {}", self.paint("1", title));
    }

    fn show(&self, label: &str, value: impl std::fmt::Display) {
        println!("  {label:<10}{value}");
    }

    // Print one verdict. `expected` is what a correct system must say.
    fn verdict(&mut self, kind: Kind, accepted: bool, expected: bool, what: &str) {
        self.line(kind, accepted, expected, what, "");
    }

    // An honest round the verifier must approve; prints the reason if it does not.
    fn approval<T>(&mut self, res: &Result<T, Rejection>, what: &str) {
        let why = res.as_ref().err().map_or(String::new(), |r| format!("   ({r:?})"));
        self.line(Honest, res.is_ok(), true, what, &why);
    }

    // A cheat the verifier must reject; prints the verifier's reason.
    fn rejection<T>(&mut self, res: Result<T, Rejection>, what: &str) {
        let why = res.as_ref().err().map_or(String::new(), |r| format!("   ({r:?})"));
        self.line(Cheat, res.is_ok(), false, what, &why);
    }

    // A cheat PayPay must refuse to answer; prints PayPay's reason.
    fn refusal(&mut self, res: Result<(), Refusal>, what: &str) {
        let why = res.as_ref().err().map_or(String::new(), |r| format!("   (PayPay: {r:?})"));
        self.line(Cheat, res.is_ok(), false, what, &why);
    }

    fn line(&mut self, kind: Kind, accepted: bool, expected: bool, what: &str, why: &str) {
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
        println!("  {label:<8}{word}  {what}{}{flag}", self.dim(why));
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
        let rule = "─".repeat(73);
        println!("\n{}", self.paint("1", &format!("── Summary {rule}")));
        println!("  honest rounds and proofs accepted:  {} of {}", self.honest.0, self.honest.1);
        println!("  cheats rejected:                    {} of {}", self.cheats.0, self.cheats.1);
        println!("  {}", self.dim("Times are single runs on this machine, not benchmarks."));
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

fn random_id() -> [u8; 32] {
    let mut r = [0u8; 32];
    OsRng.fill_bytes(&mut r);
    r
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed().as_secs_f64() * 1e3)
}

// A UTC day number as a date, e.g. 20,468 -> 2026-01-15 (Hinnant's civil_from_days).
fn date(day: u32) -> String {
    let z = day as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y}-{m:02}-{d:02}")
}

fn sgd(cents: u64) -> String {
    format!("S${}", thousands((cents / 100) as usize))
}

fn kb(bytes: usize) -> String {
    if bytes < 1_024 { format!("{bytes} B") } else { format!("{:.1} KB", bytes as f64 / 1_024.0) }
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
