//! Round 3 (review of 0.2.2): the reviewer's probes p1–p5 as regression tests against two real
//! CDK mints (cdk-mintd 0.18.8, fake Lightning). They reach inside the wallet (to put its
//! counters behind what the mint signed), so they live in the crate:
//!   MINT_A=http://127.0.0.1:3401 MINT_B=http://127.0.0.1:3402 cargo test --no-default-features --lib regress_live -- --test-threads=1
//! Skipped when MINT_A is not set.
use super::*;
use crate::http::Direct;

fn env() -> Option<(String, String)> {
    let v = (|| Some((std::env::var("MINT_A").ok()?, std::env::var("MINT_B").ok()?)))();
    if v.is_none() {
        eprintln!("SKIPPED: set MINT_A and MINT_B to run these live tests against real mints");
    }
    v
}
fn open(dir: &std::path::Path) -> Wallet {
    let net = Arc::new(Direct::default());
    Wallet::open(dir.join("wallet.json"), net.clone(), net, Arc::new(|_| {})).unwrap()
}
fn add(w: &Wallet, url: &str) -> String {
    w.add_mint(url, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string()
}
fn fund(w: &Wallet, mint: &str, amount: u64) {
    let (op, _) = w.prepare_mint(mint, "bolt11", "sat", amount, USER).unwrap();
    assert_eq!(w.run(&op).unwrap()["state"], "done");
}
fn bal(w: &Wallet, mint: &str) -> u64 {
    w.read(|s| s.mints.get(mint).map(|e| Wallet::balances(e).get("sat").copied().unwrap_or(0)).unwrap_or(0))
}
fn active(w: &Wallet, mint: &str) -> String {
    w.read(|s| s.mints[mint].keysets.iter().find(|k| k.active && k.unit.to_string() == "sat").unwrap().id.to_string())
}
fn ctr(w: &Wallet, k: &str) -> u32 {
    w.read(|s| s.counters.get(k).copied().unwrap_or(0))
}
fn set_ctr(w: &Wallet, k: &str, c: u32) {
    w.change(|s| {
        s.counters.insert(k.to_string(), c);
        Ok(())
    })
    .unwrap();
}
fn invoice(w: &Wallet, b: &str, amount: u64) -> String {
    let (op, _) = w.prepare_mint(b, "bolt11", "sat", amount, USER).unwrap();
    w.mint_invoice(&op).unwrap()["request"].as_str().unwrap().to_string()
}
/// No counter below `signed` (all signed by the mint) sits in the given-back pool.
fn no_signed_in_pool(w: &Wallet, k: &str, signed: u32) -> bool {
    w.read(|s| s.spare.get(k).is_none_or(|x| x.iter().all(|c| *c >= signed)))
}
fn words(w: &Wallet) -> String {
    w.backup_phrase().unwrap()["words"].as_str().unwrap().to_string()
}

/// p1: a payment whose blank outputs the mint signed before (CDK: "Invoice already paid or
/// pending") gives none of them back, looks the phrase up, and the next payment goes through.
#[test]
fn p1_a_payment_past_signed_blank_outputs_goes_through() {
    let Some((a, b)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let (a, b) = (add(&w, &a), add(&w, &b));
    fund(&w, &a, 1000);
    let k = active(&w, &a);
    let signed = ctr(&w, &k);
    set_ctr(&w, &k, 0);
    let mut paid = false;
    for i in 0..3 {
        let inv = invoice(&w, &b, 50);
        let (op, _) = w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap();
        let r = w.run(&op);
        eprintln!("attempt {i}: {r:?}; counter {}", ctr(&w, &k));
        assert!(no_signed_in_pool(&w, &k, signed), "a signed counter was given back");
        if r.is_ok_and(|v| v["state"] == "done") {
            paid = true;
            break;
        }
    }
    assert!(paid, "the mint stayed stuck");
    assert!(ctr(&w, &k) >= signed);
    // Paid 50 plus a routing fee; the failed attempts' coins came back.
    let left = bal(&w, &a);
    assert!((900..=950).contains(&left), "balance {left}");
}

/// p1b: a counter moved back by 7 heals the same way.
#[test]
fn p1b_a_payment_past_a_few_signed_counters_goes_through() {
    let Some((a, b)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let (a, b) = (add(&w, &a), add(&w, &b));
    fund(&w, &a, 1000);
    let k = active(&w, &a);
    let inv = invoice(&w, &b, 50);
    let (op, _) = w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap();
    assert_eq!(w.run(&op).unwrap()["state"], "done");
    let signed = ctr(&w, &k);
    set_ctr(&w, &k, signed - 7);
    let mut done = 0;
    for _ in 0..3 {
        let inv = invoice(&w, &b, 50);
        let (op, _) = w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap();
        if w.run(&op).is_ok_and(|v| v["state"] == "done") {
            done += 1;
        }
        assert!(no_signed_in_pool(&w, &k, signed));
    }
    assert!(done >= 2, "{done} of 3 payments went through");
}

/// p2: two apps hand in forged tokens together, the user tops up; a restore finds every coin.
#[test]
fn p2_concurrent_refusals_leave_no_gap_a_restore_cannot_cross() {
    let Some((a, _)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let a = add(&w, &a);
    fund(&w, &a, 100);
    let k = active(&w, &a);
    // Forged tokens of the largest amount: 64 outputs each if they got in.
    let forged = |i: u32| -> String {
        let p: Proof = serde_json::from_value(json!({ "amount": u64::MAX, "id": k, "secret": format!("forged-{i}-{}", random_id()), "C": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" })).unwrap();
        encode(&a, "sat", &[p]).unwrap()
    };
    let mut ops = vec![];
    for i in 0..10 {
        let app = if i < 5 { "app1" } else { "app2" };
        match w.receive(&forged(i), app, false, "receive", None, None) {
            Ok(op) => ops.push(op),
            Err(e) => assert!(e.starts_with("busy"), "{e}"),
        }
    }
    assert!(w.read(|s| Wallet::unsettled(s, &k)) <= MAX_UNSETTLED_APPS);
    fund(&w, &a, 64);
    for op in &ops {
        assert!(w.run(op).is_err());
    }
    assert_eq!(bal(&w, &a), 164);
    let d2 = tempfile::tempdir().unwrap();
    let w2 = open(d2.path());
    let r = w2.restore_from_phrase(&words(&w), &[a.clone()], false).unwrap();
    assert_eq!(bal(&w2, &a), 164, "{r}");
}

/// p3: a good token received with outputs the mint signed before ("Duplicate outputs") is
/// received past them, never dropped; a send the same way.
#[test]
fn p3_a_good_token_is_received_past_signed_outputs() {
    let Some((a, _)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let a = add(&w, &a);
    fund(&w, &a, 1000);
    let k = active(&w, &a);
    let d2 = tempfile::tempdir().unwrap();
    let w2 = open(d2.path());
    add(&w2, &a);
    fund(&w2, &a, 200);
    let tok = w2.send(&a, "sat", 77).unwrap()["token"].as_str().unwrap().to_string();
    let signed = ctr(&w, &k);
    set_ctr(&w, &k, signed - 20);
    let s = w.send(&a, "sat", 3);
    eprintln!("send: {s:?}");
    assert!(no_signed_in_pool(&w, &k, signed));
    let sent = s.is_ok_and(|v| v["state"] == "done");
    set_ctr(&w, &k, signed - 20);
    let op = w.receive(&tok, USER, false, "receive", None, None).unwrap();
    let before = bal(&w, &a);
    let r = w.run(&op);
    eprintln!("receive: {r:?}");
    let r = r.unwrap();
    assert_eq!(r["state"], "done");
    assert!(no_signed_in_pool(&w, &k, signed));
    // The token, less the mint's input fee, came in (the send cost 3 plus its own fee).
    let got = r["amount"].as_u64().unwrap();
    assert!((70..=77).contains(&got), "{r}");
    assert_eq!(bal(&w, &a), before + got);
    assert!(!sent || before < 1000 - 3 + 1);
    // And it all comes back from the phrase.
    let d3 = tempfile::tempdir().unwrap();
    let w3 = open(d3.path());
    w3.restore_from_phrase(&words(&w), &[a.clone()], false).unwrap();
    // The 3 sat token handed out wasn't redeemed: its coins are unspent, so they come back too.
    assert_eq!(bal(&w3, &a), bal(&w, &a) + if sent { 3 } else { 0 });
}

/// p4: a paid top-up whose outputs the mint signed before ("Invoice already paid or pending")
/// looks the phrase up and mints past them; the quote doesn't stay unclaimed.
#[test]
fn p4_a_top_up_mints_past_signed_outputs() {
    let Some((a, _)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let a = add(&w, &a);
    fund(&w, &a, 1000);
    let k = active(&w, &a);
    let signed = ctr(&w, &k);
    set_ctr(&w, &k, signed - 20);
    let (op, _) = w.prepare_mint(&a, "bolt11", "sat", 100, USER).unwrap();
    let mut done = false;
    for i in 0..2 {
        let r = w.run(&op);
        eprintln!("mint try {i}: {r:?}");
        if r.is_ok_and(|v| v["state"] == "done") {
            done = true;
            break;
        }
    }
    assert!(done, "the paid quote stayed unclaimed");
    assert_eq!(bal(&w, &a), 1100);
    assert!(no_signed_in_pool(&w, &k, signed));
}

/// p5: a mint with a paid, unclaimed top-up isn't removed, forced or not.
#[test]
fn p5_a_paid_top_up_keeps_its_mint() {
    let Some((a, _)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let a = add(&w, &a);
    let (op, _) = w.prepare_mint(&a, "bolt11", "sat", 100, USER).unwrap();
    w.mint_invoice(&op).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2)); // the fake backend pays it
    assert!(w.remove_mint(&a, false).is_err());
    assert!(w.remove_mint(&a, true).is_err());
    assert_eq!(w.read(|s| s.ops.len()), 1);
    assert_eq!(w.run(&op).unwrap()["state"], "done");
    assert_eq!(bal(&w, &a), 100);
}
