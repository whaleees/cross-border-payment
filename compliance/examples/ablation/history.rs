// Andi's history for the ablation experiments: built once per kind and size, saved
// under target/, loaded in seconds afterwards. Same file format idea as compare.rs,
// but the dates of the records are chosen (see Spread) and the registry's T is chosen
// when the history is loaded.

use std::path::PathBuf;

use compliance::operator::{Entry, NullifierSet, Operator};
use compliance::paypay::{PayPay, Record, SavedAccount, User};
use compliance::state_token::StateToken;
use compliance::verifier::Verifier;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::{RistrettoPoint, Scalar};
use ed25519_dalek::{Signature, SigningKey};
use ibc::commitment::Commitment;
use rand_core::OsRng;

pub const ANDI: User = 1;
pub const DAY: u32 = 20_741; // the day a measured round happens (15 Oct 2026)
pub const BUILD: u32 = DAY - 1; // the day the history is built
pub const LIMIT: u64 = u64::MAX / 4; // a limit nobody reaches here
const FORMAT: &[u8; 8] = b"ablhist1";

// Which dates the history's records carry.
#[derive(Clone, Copy, Debug)]
pub enum Spread {
    Recent,       // every record on BUILD
    Expired(usize), // e records ten days before BUILD, the rest on BUILD
    Year,         // spread evenly over the 365 days up to BUILD
}

impl Spread {
    pub fn tag(self) -> String {
        match self {
            Spread::Recent => "recent".into(),
            Spread::Expired(e) => format!("expired{e}"),
            Spread::Year => "year".into(),
        }
    }

    fn date(self, i: usize, total: usize) -> u32 {
        match self {
            Spread::Recent => BUILD,
            Spread::Expired(e) => if i < e { BUILD - 10 } else { BUILD },
            Spread::Year => BUILD - (i * 364 / total.max(1)) as u32,
        }
    }
}

// Operator, verifier and PayPay on given keys, with a registry of period T. The same
// keys give the same signatures on the saved state token whatever T is.
pub fn parties(op_sk: &SigningKey, v_sk: &SigningKey, period: u32) -> (Operator, Verifier, PayPay) {
    let mut op = Operator::with_key(op_sk.clone()).with_period(period);
    op.register(1, v_sk.verifying_key(), LIMIT);
    let signed = op.publish();
    let verifier = Verifier::new(1, v_sk.clone(), &signed, &op.public_key()).unwrap();
    let paypay = PayPay::new(&signed, &op.public_key()).unwrap();
    (op, verifier, paypay)
}

// Andi with n - 1 records and a state token, as in compare.rs, with the records' dates
// taken from the spread. Each payment brings in at most 999 domestic records.
fn build(n: usize, spread: Spread, op_sk: &SigningKey, v_sk: &SigningKey) -> (PayPay, Verifier, NullifierSet) {
    let (mut op, mut verifier, mut paypay) = parties(op_sk, v_sk, 365);
    paypay.register(ANDI, b"Andi, passport TR0001234");
    let total = n - 1;
    let mut missing = total;
    while missing > 0 {
        let domestic = (missing - 1).min(999);
        for k in 0..domestic {
            paypay.record_domestic(ANDI, 100, spread.date(total - missing + k, total));
        }
        let tid = paypay.issue_tid(ANDI);
        let req = verifier.ask(tid, 100, BUILD);
        let pkg = paypay.respond(&req, BUILD).unwrap();
        let token = verifier.decide(&mut op.ns, &req.x.round_id, &pkg).unwrap();
        assert!(paypay.accept(&req.x.round_id, token));
        missing -= domestic + 1;
        eprint!("\rBuilding Andi's history ({}): {} of {} records", spread.tag(), total - missing, total);
    }
    eprintln!();
    (paypay, verifier, op.ns)
}

fn save(path: &PathBuf, n: usize, op_sk: &SigningKey, v_sk: &SigningKey, paypay: &PayPay, ns: &NullifierSet) {
    let acct = paypay.export_account(ANDI).expect("an approved history");
    let mut out = Vec::new();
    out.extend(FORMAT);
    out.extend((n as u64).to_le_bytes());
    out.extend(op_sk.to_bytes());
    out.extend(v_sk.to_bytes());
    out.extend(acct.id.to_bytes());
    out.extend(acct.token.kid.to_le_bytes());
    out.extend(acct.token.cm);
    out.extend(acct.token.sig.to_bytes());
    out.extend(acct.rho);
    out.extend((acct.list.len() as u64).to_le_bytes());
    for r in &acct.list {
        out.extend(r.c.0.compress().to_bytes());
        out.extend(r.d.0.compress().to_bytes());
        out.extend(r.v.to_le_bytes());
        out.extend(r.t.to_le_bytes());
        out.extend(r.r.to_bytes());
        out.extend(r.s.to_bytes());
    }
    let entries: Vec<&Entry> = ns.entries().collect();
    out.extend((entries.len() as u64).to_le_bytes());
    for e in entries {
        let (kind, bytes) = match e {
            Entry::Nullifier(b) => (0u8, b),
            Entry::Tag(b) => (1u8, b),
        };
        out.push(kind);
        out.extend(bytes);
    }
    std::fs::write(path, out).expect("write the history file");
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const L: usize>(&mut self) -> Option<[u8; L]> {
        let (head, rest) = self.0.split_at_checked(L)?;
        self.0 = rest;
        head.try_into().ok()
    }
    fn u64(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }
    fn point(&mut self) -> Option<RistrettoPoint> {
        CompressedRistretto(self.take()?).decompress()
    }
    fn scalar(&mut self) -> Option<Scalar> {
        Scalar::from_canonical_bytes(self.take()?).into()
    }
}

fn load(path: &PathBuf, n: usize, period: u32) -> Option<(PayPay, Verifier, NullifierSet)> {
    let bytes = std::fs::read(path).ok()?;
    let mut rd = Reader(&bytes);
    if rd.take::<8>()? != *FORMAT || rd.u64()? != n as u64 {
        return None;
    }
    let (op_sk, v_sk) = (SigningKey::from_bytes(&rd.take()?), SigningKey::from_bytes(&rd.take()?));
    let id = rd.scalar()?;
    let token = StateToken { kid: u32::from_le_bytes(rd.take()?), cm: rd.take()?, sig: Signature::from_bytes(&rd.take()?) };
    let rho = rd.take()?;
    let list = (0..rd.u64()?)
        .map(|_| {
            Some(Record {
                c: Commitment(rd.point()?),
                d: Commitment(rd.point()?),
                v: rd.u64()?,
                t: u32::from_le_bytes(rd.take()?),
                r: rd.scalar()?,
                s: rd.scalar()?,
            })
        })
        .collect::<Option<Vec<Record>>>()?;
    let mut ns = NullifierSet::default();
    for _ in 0..rd.u64()? {
        let kind: [u8; 1] = rd.take()?;
        let b = rd.take()?;
        ns.insert_if_absent(if kind[0] == 0 { Entry::Nullifier(b) } else { Entry::Tag(b) });
    }
    let (_, verifier, mut paypay) = parties(&op_sk, &v_sk, period);
    paypay.import_account(ANDI, SavedAccount { id, list, token, rho });
    Some((paypay, verifier, ns))
}

// Andi's history with n - 1 records (so the next payment has N = n) and a registry of
// period `period`. Built the first time, loaded afterwards.
pub fn history(n: usize, spread: Spread, period: u32) -> (PayPay, Verifier, NullifierSet) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
    let path = dir.join(format!("ablation-history-{}-{n}.bin", spread.tag()));
    if let Some(state) = load(&path, n, period) {
        eprintln!("Loaded history {} N = {n} from {}", spread.tag(), path.display());
        return state;
    }
    let (op_sk, v_sk) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
    let (paypay, _, ns) = build(n, spread, &op_sk, &v_sk);
    save(&path, n, &op_sk, &v_sk, &paypay, &ns);
    load(&path, n, period).expect("the history just saved loads")
}
