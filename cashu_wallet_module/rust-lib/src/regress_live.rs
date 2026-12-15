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
fn elsewhere(w: &Wallet, mint: &str) -> bool {
    w.read(|s| s.mints[mint].elsewhere)
}
fn words(w: &Wallet) -> String {
    w.backup_phrase().unwrap()["words"].as_str().unwrap().to_string()
}

/// p1: a payment whose blank outputs the mint signed before (CDK: "Invoice already paid or
/// pending") gives none of them back and marks the mint "phrase used elsewhere" (decision 4);
/// after Skip ahead the next payment goes through.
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
    let (mut paid, mut marked) = (false, false);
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
        if elsewhere(&w, &a) {
            w.skip_ahead(&a).unwrap();
            marked = true;
        }
    }
    assert!(marked, "the mint wasn't marked");
    assert!(paid, "the mint stayed stuck");
    assert!(ctr(&w, &k) >= signed);
    // Paid 50 plus a routing fee; the failed attempts' coins came back.
    let left = bal(&w, &a);
    assert!((900..=950).contains(&left), "balance {left}");
}

/// p1b: a counter moved back by 7: the same, marked, then Skip ahead.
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
        if elsewhere(&w, &a) {
            w.skip_ahead(&a).unwrap();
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
/// kept, the mint marked (decision 4); after Skip ahead it is received, never dropped. A send
/// the same way.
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
    if elsewhere(&w, &a) {
        w.skip_ahead(&a).unwrap();
    }
    set_ctr(&w, &k, signed - 20);
    let op = w.receive(&tok, USER, false, "receive", None, None).unwrap();
    let before = bal(&w, &a);
    let r = match w.run(&op) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("receive: {e}");
            assert!(e.contains("Skip ahead") && elsewhere(&w, &a), "{e}");
            w.skip_ahead(&a).unwrap();
            w.run(&op).unwrap()
        }
    };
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
/// marks the mint (decision 4) and keeps the quote; after Skip ahead it mints.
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
        assert!(elsewhere(&w, &a));
        w.skip_ahead(&a).unwrap();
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
    // The fake backend pays it, after a moment (wait for it: a remove while it is still
    // unpaid rightly goes through).
    let q = w.read(|s| match &s.ops[0].kind {
        OpKind::Mint { quote: Some(q), .. } => q.clone(),
        _ => unreachable!(),
    });
    let net = Direct::default();
    let c = crate::mint::MintClient::new(&net, &a, "p5");
    for _ in 0..30 {
        if c.mint_quote_state("bolt11", &q).is_ok_and(|v| crate::mint::quote_paid(&v, 100)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert!(w.remove_mint(&a, false).is_err());
    assert!(w.remove_mint(&a, true).is_err());
    assert_eq!(w.read(|s| s.ops.len()), 1);
    assert_eq!(w.run(&op).unwrap()["state"], "done");
    assert_eq!(bal(&w, &a), 100);
}

// ---- round 4 (review of 0.2.3) ----
// A third mint that the test rotates: MINT_C=http://127.0.0.1:3403 and ROTATE_C=<a command
// that rotates its sat keyset and returns once the new one is active>.

fn rot_env() -> Option<(String, String)> {
    let v = (|| Some((std::env::var("MINT_C").ok()?, std::env::var("ROTATE_C").ok()?)))();
    if v.is_none() {
        eprintln!("SKIPPED: set MINT_C and ROTATE_C to run the keyset rotation tests");
    }
    v
}
fn rotate(cmd: &str) {
    let out = std::process::Command::new(cmd).output().unwrap();
    assert!(out.status.success(), "rotation failed: {}", String::from_utf8_lossy(&out.stderr));
}

/// #1: a token written down before the mint rotated its keyset is received on the new one.
#[test]
fn r4_a_token_is_received_across_a_rotation() {
    let Some((c, rot)) = rot_env() else { return };
    let d = tempfile::tempdir().unwrap();
    let src = open(d.path());
    let c = add(&src, &c);
    fund(&src, &c, 64);
    let tok = src.send(&c, "sat", 20).unwrap()["token"].as_str().unwrap().to_string();
    let d2 = tempfile::tempdir().unwrap();
    let w = open(d2.path());
    add(&w, &c);
    let op = w.receive(&tok, USER, false, "receive", None, None).unwrap();
    rotate(&rot);
    let r = w.run(&op);
    eprintln!("receive across the rotation: {r:?}");
    assert_eq!(r.unwrap()["state"], "done");
    assert!(bal(&w, &c) > 0);
    let k = active(&w, &c);
    assert!(w.read(|s| s.mints[&c].proofs.iter().all(|p| p.keyset_id.to_string() == k)));
}

/// #1: a paid top-up whose outputs were made on the keyset the mint then rotated out mints on
/// the new one.
#[test]
fn r4_a_paid_top_up_mints_across_a_rotation() {
    let Some((c, rot)) = rot_env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let c = add(&w, &c);
    let (op, _) = w.prepare_mint(&c, "bolt11", "sat", 100, USER).unwrap();
    w.mint_invoice(&op).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3)); // the fake backend pays it
    let k = Id::from_str(&active(&w, &c)).unwrap();
    w.change(|s| {
        let outs = Wallet::make_outputs(s, k, &split(100), false, USER)?;
        s.ops.iter_mut().find(|o| o.id == op).unwrap().outputs = outs;
        Ok(())
    })
    .unwrap();
    rotate(&rot);
    let r = w.run(&op);
    eprintln!("top-up across the rotation: {r:?}");
    assert_eq!(r.unwrap()["state"], "done");
    assert_eq!(bal(&w, &c), 100);
}

/// #1: right after a rotation (the wallet still takes the old keyset for active) a send goes
/// through on the new one, and everything comes back from the phrase.
#[test]
fn r4_a_send_right_after_a_rotation() {
    let Some((c, rot)) = rot_env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let c = add(&w, &c);
    fund(&w, &c, 200);
    rotate(&rot);
    // Several sends: at least one needs a swap (change).
    for amount in [7, 13, 50] {
        let v = w.send(&c, "sat", amount);
        eprintln!("send {amount}: {v:?}");
        assert!(v.unwrap()["token"].is_string());
    }
    let d2 = tempfile::tempdir().unwrap();
    let w2 = open(d2.path());
    w2.restore_from_phrase(&words(&w), &[c.clone()], false).unwrap();
    // The tokens nobody redeemed come back too.
    assert!(bal(&w2, &c) >= bal(&w, &c) + 70 - 5, "{} vs {}", bal(&w2, &c), bal(&w, &c));
}

/// #6: a token an app spent and settled isn't taken back by a restore of the same phrase.
#[test]
fn r4_a_settled_token_is_not_restored() {
    let Some((a, _)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let a = add(&w, &a);
    fund(&w, &a, 100);
    let g = w.request_grant("app", &a, "sat", 50, "day", "x").unwrap();
    w.decide_grant(&g.id, crate::grants::GrantState::Active).unwrap();
    let t = w.spend("app", &g.id, 20).unwrap()["token"].as_str().unwrap().to_string();
    w.settle("app", &t, "").unwrap();
    let before = bal(&w, &a);
    w.restore_from_phrase(&words(&w), &[a.clone()], true).unwrap();
    assert_eq!(bal(&w, &a), before);
}

/// Round 5 (review of 0.2.4), live: a token whose coins are locked to someone else (P2PK) is
/// refused by the mint for its own coins (cdk 0.18.8: code 20008) and dropped, not kept and
/// retried for ever.
#[test]
fn r5_a_locked_token_is_dropped_not_kept() {
    let Some((a, _)) = env() else { return };
    use cashu::nuts::nut10::{Kind, Secret as N10, SecretData};
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let a = add(&w, &a);
    let net = Direct::default();
    let c = MintClient::new(&net, &a, "x");
    let ks = active(&w, &a);
    let id = Id::from_str(&ks).unwrap();
    let keys = c.keys(&ks).unwrap().keys;
    let lock = SecretKey::generate();
    let q = c.mint_quote("bolt11", 8, "sat", &lock.public_key(), &Value::Null).unwrap();
    let qid = q["quote"].as_str().unwrap().to_string();
    for _ in 0..40 {
        if quote_paid(&c.mint_quote_state("bolt11", &qid).unwrap(), 8) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let other = SecretKey::generate().public_key();
    let n10 = N10::new(Kind::P2PK, SecretData::new(other.to_hex(), None::<Vec<Vec<String>>>));
    let secret: Secret = n10.try_into().unwrap();
    let (b, r) = blind_message(&secret.to_bytes(), None).unwrap();
    let mut req = MintRequest { quote: qid, outputs: vec![BlindedMessage::new(Amount::from(8u64), id, b)], signature: None };
    req.sign(&lock).unwrap();
    let sigs = c.mint("bolt11", &req).unwrap();
    let p = construct_proofs(sigs, vec![r], vec![secret], &keys).unwrap();
    let t = encode(&a, "sat", &p).unwrap();
    let op = w.receive(&t, USER, false, "receive", None, None).unwrap();
    assert!(w.run(&op).is_err());
    assert!(w.read(|s| !s.ops.iter().any(|o| o.id == op)), "a token refused for its own coins is kept");
    assert_eq!(bal(&w, &a), 0);
}

/// Round 5, #3, live: a token an app spent and settled with change isn't credited back by a
/// restore while the payee holds it unredeemed.
#[test]
fn r5_a_token_settled_with_change_is_not_restored() {
    let Some((a, _)) = env() else { return };
    let d = tempfile::tempdir().unwrap();
    let w = open(d.path());
    let a = add(&w, &a);
    fund(&w, &a, 100);
    let g = w.request_grant("app", &a, "sat", 50, "day", "x").unwrap();
    w.decide_grant(&g.id, crate::grants::GrantState::Active).unwrap();
    let t = w.spend("app", &g.id, 20).unwrap()["token"].as_str().unwrap().to_string();
    let d2 = tempfile::tempdir().unwrap();
    let payee = open(d2.path());
    add(&payee, &a);
    fund(&payee, &a, 8); // more than 4: the mint may take an input fee
    let change = payee.send(&a, "sat", 4).unwrap()["token"].as_str().unwrap().to_string();
    let op = w.settle("app", &t, &change).unwrap().unwrap();
    w.run(&op).unwrap();
    let before = bal(&w, &a);
    let r = w.restore_from_phrase(&words(&w), &[a.clone()], true).unwrap();
    assert_eq!(r["mints"][0]["ok"], true, "{r}");
    assert_eq!(bal(&w, &a), before, "the payee's unredeemed token was credited back");
}
