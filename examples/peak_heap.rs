use std::hint::black_box;

use ibc::batchver::{BatchItem, batch_verify};
use ibc::commitment::{Commitment, verify};
use ibc::commitment::{Opening, commit, random_blinding};
use ibc::fulleq::FullEqProof;
use ibc::ideq::IdEqProof;
use ibc::mideq::MIDEqProof;
use ibc::params::{PublicParams, hash_identity, value_to_scalar};
use ibc::txver::TxVerProof;
use ibc::veq::VEqProof;
use ibc::vver::VVerProof;

const CTX: &[u8] = b"tx-000001";

fn same_identity(pp: &PublicParams, n: usize) -> (Vec<Commitment>, Vec<Opening>) {
    let id = hash_identity(b"alice");
    let os: Vec<Opening> = (0..n as u64)
        .map(|k| Opening {
            id,
            val: value_to_scalar(100 + k),
            blinding: random_blinding(),
        })
        .collect();
    (os.iter().map(|o| commit(pp, o)).collect(), os)
}

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
struct Meter;
#[global_allocator]
static METER: Meter = Meter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
// Single thread, requested live bytes. Forward all layouts to System unchanged.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            PEAK.fetch_max(LIVE.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            LIVE.fetch_sub(l.size(), Relaxed);
            PEAK.fetch_max(LIVE.fetch_add(n, Relaxed) + n, Relaxed);
        }
        q
    }
}
fn measure<T>(name: &str, size: usize, f: impl Fn() -> T) {
    drop(black_box(f()));
    for i in 1..=10 {
        let base = LIVE.load(Relaxed);
        PEAK.store(base, Relaxed);
        drop(black_box(f()));
        let peak = PEAK.load(Relaxed) - base;
        assert_eq!(LIVE.load(Relaxed), base);
        println!("{name},{size},{i},{peak}");
    }
}
fn main() {
    println!("operation,size,trial,peak_heap_bytes");
    // Fixtures built ONCE, outside the timed loops.
    let pp = PublicParams::setup();
    let id = hash_identity(b"alice");
    let v = value_to_scalar(1_500);

    // alice's registration commitment, and one transaction commitment.
    let o_ref = Opening {
        id,
        val: value_to_scalar(0),
        blinding: random_blinding(),
    };
    let o_tx = Opening {
        id,
        val: v,
        blinding: random_blinding(),
    };
    let c_ref = commit(&pp, &o_ref);
    let c_tx = commit(&pp, &o_tx);

    // bob receives the same value (for Pi.VEq: same value, different identity).
    let o_bob = Opening {
        id: hash_identity(b"bob"),
        val: v,
        blinding: random_blinding(),
    };
    let c_bob = commit(&pp, &o_bob);

    // a re-randomisation of c_tx (for Pi.FullEq).
    let o_rr = Opening {
        blinding: o_tx.blinding + random_blinding(),
        ..o_tx
    };
    let c_rr = commit(&pp, &o_rr);

    measure("commit", 1, || commit(&pp, black_box(&o_tx)));
    measure("opening_verify", 1, || assert!(verify(&pp, &c_tx, &o_tx)));
    let pi = IdEqProof::prove(&pp, &c_ref, &c_tx, &o_ref, &o_tx, CTX);
    measure("ideq_prove", 1, || {
        IdEqProof::prove(&pp, &c_ref, &c_tx, &o_ref, &o_tx, black_box(CTX))
    });
    measure("ideq_verify", 1, || {
        assert!(black_box(&pi).verify(&pp, &c_ref, &c_tx, CTX))
    });

    // Pi.VVer -- c_tx holds the public value v.
    let pv = VVerProof::prove(&pp, &c_tx, v, &o_tx, CTX);
    measure("vver_prove", 1, || {
        VVerProof::prove(&pp, &c_tx, v, &o_tx, black_box(CTX))
    });
    measure("vver_verify", 1, || {
        assert!(black_box(&pv).verify(&pp, &c_tx, v, CTX))
    });

    // Pi.VEq -- c_tx and c_bob hold the same hidden value.
    let pe = VEqProof::prove(&pp, &c_tx, &c_bob, &o_tx, &o_bob, CTX);
    measure("veq_prove", 1, || {
        VEqProof::prove(&pp, &c_tx, &c_bob, &o_tx, &o_bob, black_box(CTX))
    });
    measure("veq_verify", 1, || {
        assert!(black_box(&pe).verify(&pp, &c_tx, &c_bob, CTX))
    });

    // Pi.FullEq -- c_rr is a re-randomisation of c_tx.
    let pf = FullEqProof::prove(&pp, &c_tx, &c_rr, &o_tx, &o_rr, CTX);
    measure("fulleq_prove", 1, || {
        FullEqProof::prove(&pp, &c_tx, &c_rr, &o_tx, &o_rr, black_box(CTX))
    });
    measure("fulleq_verify", 1, || {
        assert!(black_box(&pf).verify(&pp, &c_tx, &c_rr, CTX))
    });

    // Pi.TxVer -- c_tx has c_ref's identity AND holds v, under one challenge.
    let pt = TxVerProof::prove(&pp, &c_ref, &c_tx, v, &o_ref, &o_tx, CTX);
    measure("txver_prove", 1, || {
        TxVerProof::prove(&pp, &c_ref, &c_tx, v, &o_ref, &o_tx, black_box(CTX))
    });
    measure("txver_verify", 1, || {
        assert!(black_box(&pt).verify(&pp, &c_ref, &c_tx, v, CTX))
    });

    // Task (d) -- the Basic way: the same two facts as Pi.TxVer, as two independent
    // proofs (pi and pv from above).
    measure("basic_tx_prove", 1, || {
        let a = IdEqProof::prove(&pp, &c_ref, &c_tx, &o_ref, &o_tx, black_box(CTX));
        let b = VVerProof::prove(&pp, &c_tx, v, &o_tx, black_box(CTX));
        (a, b)
    });
    measure("basic_tx_verify", 1, || {
        assert!(black_box(&pi).verify(&pp, &c_ref, &c_tx, CTX));
        assert!(black_box(&pv).verify(&pp, &c_tx, v, CTX));
    });

    for n in [2usize, 5, 10, 50, 100, 500, 1000] {
        let (cs, os) = same_identity(&pp, n);
        let mp = MIDEqProof::prove(&pp, &cs, &os, CTX);
        let basic: Vec<IdEqProof> = (1..n)
            .map(|i| IdEqProof::prove(&pp, &cs[0], &cs[i], &os[0], &os[i], CTX))
            .collect();

        measure("mideq_prove", n, || {
            MIDEqProof::prove(&pp, black_box(&cs), &os, CTX)
        });
        measure("mideq_verify", n, || {
            assert!(black_box(&mp).verify(&pp, &cs, CTX))
        });
        // Basic: one Π.IDEq for c1 vs ci, every i = 2..n.
        measure("basic_prove", n, || {
            (1..n)
                .map(|i| IdEqProof::prove(&pp, &cs[0], &cs[i], &os[0], &os[i], black_box(CTX)))
                .collect::<Vec<_>>()
        });
        measure("basic_verify", n, || {
            for (k, q) in black_box(&basic).iter().enumerate() {
                assert!(q.verify(&pp, &cs[0], &cs[k + 1], CTX));
            }
        });
    }
    for m in [1usize, 8, 10, 100, 1000, 10000] {
        let items: Vec<BatchItem> = (0..m as u64)
            .map(|j| {
                let o0 = Opening {
                    id,
                    val: value_to_scalar(j),
                    blinding: random_blinding(),
                };
                let o1 = Opening {
                    id,
                    val: value_to_scalar(j + 1),
                    blinding: random_blinding(),
                };
                let (c0, c1) = (commit(&pp, &o0), commit(&pp, &o1));
                BatchItem {
                    c0,
                    c1,
                    ctx: CTX,
                    proof: IdEqProof::prove(&pp, &c0, &c1, &o0, &o1, CTX),
                }
            })
            .collect();

        measure("batch", m, || assert!(batch_verify(&pp, black_box(&items))));
        measure("individual", m, || {
            for it in black_box(&items) {
                assert!(it.proof.verify(&pp, &it.c0, &it.c1, it.ctx));
            }
        });
    }
}
