// E9: false rejections (an honest round that is refused) and false approvals (a cheating
// round that is approved), counted over randomly generated histories. Every attack is the
// one a test in src/ already names, now repeated on random lists, days, amounts and
// positions instead of one fixed case. The counts are what the thesis reports; zero is the
// target in the proposal.

use compliance::operator::Operator;
use compliance::package::Start;
use compliance::params::Params;
use compliance::paypay::PayPay;
use compliance::state_token::StateToken;
use compliance::verifier::{Rejection, Verifier};
use curve25519_dalek::{RistrettoPoint, Scalar};
use ed25519_dalek::SigningKey;
use ibc::commitment::{Commitment, Opening, commit};
use ibc::params::hash_identity;
use rand_core::{OsRng, RngCore};

use crate::Csv;
use crate::history::ANDI;

const SG: u32 = 1;
const TH: u32 = 2;
const SG_LIMIT: u64 = 500_000;
const TH_LIMIT: u64 = 300_000;
const START: u32 = 20_741;

struct World {
    op: Operator,
    sg: Verifier,
    th: Verifier,
    paypay: PayPay,
}

fn world() -> World {
    let (sk_sg, sk_th) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
    let mut op = Operator::new();
    op.register(SG, sk_sg.verifying_key(), SG_LIMIT);
    op.register(TH, sk_th.verifying_key(), TH_LIMIT);
    let signed = op.publish();
    let sg = Verifier::new(SG, sk_sg, &signed, &op.public_key()).unwrap();
    let th = Verifier::new(TH, sk_th, &signed, &op.public_key()).unwrap();
    let mut paypay = PayPay::new(&signed, &op.public_key()).unwrap();
    paypay.register(ANDI, b"Andi, passport TR0001234");
    World { op, sg, th, paypay }
}

fn rnd(n: u32) -> u32 {
    OsRng.next_u32() % n
}

// One full honest round at a random verifier.
fn pay(w: &mut World, v: u64, day: u32) -> Result<StateToken, Rejection> {
    let verifier = if rnd(2) == 0 { &mut w.sg } else { &mut w.th };
    let tid = w.paypay.issue_tid(ANDI);
    let req = verifier.ask(tid, v, day);
    let pkg = w.paypay.respond(&req, day).expect("PayPay answers an honest request");
    let token = verifier.decide(&mut w.op.ns, &req.x.round_id, &pkg)?;
    assert!(w.paypay.accept(&req.x.round_id, token));
    Ok(token)
}

// A random honest prefix: `rounds` payments with 0-3 domestic records before each and up
// to 150 days between them (so some records expire along the way). Returns the next day,
// or the rejection of an honest round.
fn prefix(w: &mut World, rounds: u32) -> Result<u32, Rejection> {
    let mut day = START;
    for _ in 0..rounds {
        for _ in 0..rnd(4) {
            w.paypay.record_domestic(ANDI, 1 + rnd(1_000) as u64, day - rnd(60));
        }
        pay(w, 1 + rnd(1_000) as u64, day)?;
        day += 1 + rnd(150);
    }
    Ok(day)
}

fn honest() -> bool {
    let mut w = world();
    prefix(&mut w, 1 + rnd(4)).is_ok()
}

// A package of the next round, made by an honest PayPay on a copy, for the attacks
// that change the package before the verifier sees it.
fn tampered(change: impl FnOnce(&mut compliance::package::Package)) -> bool {
    let mut w = world();
    let day = prefix(&mut w, 2 + rnd(2)).expect("honest prefix");
    let mut copy = w.paypay.clone();
    let req = w.th.ask(copy.issue_tid(ANDI), 1_000, day);
    let mut pkg = copy.respond(&req, day).expect("PayPay answers");
    change(&mut pkg);
    w.th.decide(&mut w.op.ns, &req.x.round_id, &pkg).is_ok() // true = wrongly approved
}

fn random_point() -> Commitment {
    Commitment(RistrettoPoint::random(&mut OsRng))
}

fn rollback() -> bool {
    let mut w = world();
    let day = prefix(&mut w, 1 + rnd(3)).expect("honest prefix");
    let before = w.paypay.clone();
    pay(&mut w, 1_000, day).expect("honest");
    w.paypay = before;
    pay_any(&mut w, day + 1)
}

fn re_register() -> bool {
    let mut w = world();
    let fresh = w.paypay.clone();
    let day = prefix(&mut w, 1 + rnd(3)).expect("honest prefix");
    w.paypay = fresh;
    pay_any(&mut w, day)
}

// A payment that the verifier may reject; true when it was approved.
fn pay_any(w: &mut World, day: u32) -> bool {
    let verifier = &mut w.th;
    let tid = w.paypay.issue_tid(ANDI);
    let req = verifier.ask(tid, 1_000, day);
    match w.paypay.respond(&req, day) {
        Ok(pkg) => verifier.decide(&mut w.op.ns, &req.x.round_id, &pkg).is_ok(),
        Err(_) => false,
    }
}

fn wrong_round() -> bool {
    let mut w = world();
    let day = prefix(&mut w, 2).expect("honest prefix");
    let mut copy = w.paypay.clone();
    let req1 = w.th.ask(copy.issue_tid(ANDI), 1_000, day);
    let pkg1 = copy.respond(&req1, day).expect("PayPay answers");
    let req2 = w.th.ask(copy.issue_tid(ANDI), 1_000, day);
    w.th.decide(&mut w.op.ns, &req2.x.round_id, &pkg1).is_ok()
}

fn over_limit() -> bool {
    let mut w = world();
    let day = prefix(&mut w, 1 + rnd(3)).expect("honest prefix");
    let tid = w.paypay.issue_tid(ANDI);
    let req = w.sg.ask(tid, SG_LIMIT + 1 + rnd(1_000) as u64, day);
    w.paypay.respond(&req, day).is_ok() // true = PayPay answered a request over the limit
}

pub fn run(trials: usize) {
    let pp = Params::setup().pp;
    let attacks: Vec<(&str, Box<dyn Fn() -> bool>)> = vec![
        ("rollback_old_token", Box::new(rollback)),
        ("re_registration", Box::new(re_register)),
        ("package_for_another_round", Box::new(wrong_round)),
        ("request_over_the_limit", Box::new(over_limit)),
        (
            "foreign_record_in_old_list",
            Box::new(move || {
                tampered(|pkg| {
                    if let Start::Token { c_old, .. } = &mut pkg.data.start {
                        let j = rnd(c_old.len() as u32) as usize;
                        c_old[j] = commit(&pp, &Opening { id: hash_identity(b"someone else"), val: Scalar::from(1u64), blinding: Scalar::ONE });
                    }
                })
            }),
        ),
        ("replaced_output_commitment", Box::new(|| tampered(|p| { let j = rnd(p.data.c_out.len() as u32) as usize; p.data.c_out[j] = random_point(); }))),
        (
            "dates_moved_apart_from_amounts",
            Box::new(|| {
                tampered(|p| {
                    let n = p.data.d_out.len() as u32;
                    let (i, j) = (rnd(n) as usize, rnd(n) as usize);
                    if i == j { p.data.d_out[i] = random_point() } else { p.data.d_out.swap(i, j) }
                })
            }),
        ),
        (
            "amounts_moved_apart_from_dates",
            Box::new(|| {
                tampered(|p| {
                    let n = p.data.c_out.len() as u32;
                    let (i, j) = (rnd(n) as usize, rnd(n) as usize);
                    if i == j { p.data.c_out[i] = random_point() } else { p.data.c_out.swap(i, j) }
                })
            }),
        ),
        ("wrong_expired_count", Box::new(|| tampered(|p| p.data.e = p.data.e.wrapping_add(1)))),
        ("forged_front_total", Box::new(|| tampered(|p| p.data.v_s = random_point()))),
    ];

    let mut csv = Csv::new("E9_correctness", "case,trials,wrong,kind");
    let mut false_rejections = 0;
    for i in 1..=trials {
        eprint!("\rhonest rounds: {i}/{trials}");
        if !honest() {
            false_rejections += 1;
        }
    }
    eprintln!();
    println!("honest histories  trials {trials}  falsely rejected {false_rejections}");
    csv.row(format!("honest_histories,{trials},{false_rejections},false_rejection"));
    for (name, attack) in &attacks {
        let mut wrongly_approved = 0;
        for i in 1..=trials {
            eprint!("\r{name}: {i}/{trials}");
            if attack() {
                wrongly_approved += 1;
            }
        }
        eprintln!();
        println!("{name:<32} trials {trials}  falsely approved {wrongly_approved}");
        csv.row(format!("{name},{trials},{wrongly_approved},false_approval"));
    }
}
