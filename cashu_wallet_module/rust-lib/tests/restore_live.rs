//! Restoring a wallet from its recovery phrase (NUT-13 + NUT-09) against two real CDK mints with
//! the fake Lightning backend:
//!   MINT_A=http://127.0.0.1:3401 MINT_B=http://127.0.0.1:3402 cargo test --no-default-features --test restore_live -- --test-threads=1
//! Skipped when MINT_A is not set.

use std::sync::Arc;

use logos_cashu_wallet::http::Direct;
use logos_cashu_wallet::wallet::{Route, Wallet, USER};
use serde_json::Value;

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

fn bal(w: &Wallet, mint: &str) -> u64 {
    w.read(|s| s.mints.get(mint).map(|e| Wallet::balances(e).get("sat").copied().unwrap_or(0)).unwrap_or(0))
}

fn fund(w: &Wallet, mint: &str, amount: u64) {
    let (op, _) = w.prepare_mint(mint, "bolt11", "sat", amount, USER).unwrap();
    assert_eq!(w.run(&op).unwrap()["state"], "done");
}

fn words(w: &Wallet) -> String {
    w.backup_phrase().unwrap()["words"].as_str().unwrap().to_string()
}

#[test]
fn a_fresh_wallet_restores_what_the_phrase_made() {
    let Some((a, b)) = env() else { return };
    let d1 = tempfile::tempdir().unwrap();
    let w = open(d1.path());
    let a = w.add_mint(&a, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    let b = w.add_mint(&b, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    fund(&w, &a, 1000);
    // spend: a token another wallet redeems (spent at the mint, so not restored)
    let t = w.send(&a, "sat", 100).unwrap();
    let token = t["token"].as_str().unwrap().to_string();
    let d2 = tempfile::tempdir().unwrap();
    let other = open(d2.path());
    other.add_mint(&a, Route::Direct).unwrap();
    let op = other.receive(&token, USER, false, "receive", None, None).unwrap();
    assert_eq!(other.run(&op).unwrap()["state"], "done");
    w.settle(USER, &token, "").unwrap();
    // swap: receive a token back from the other wallet
    let back = other.send(&a, "sat", 50).unwrap()["token"].as_str().unwrap().to_string();
    let op = w.receive(&back, USER, false, "receive", None, None).unwrap();
    assert_eq!(w.run(&op).unwrap()["state"], "done");
    // move: pay the other mint's invoice from this one (melt change on blank outputs)
    let q = w.quote_move(&a, &b, "sat", 300).unwrap();
    let melt = w.confirm_move(q["operation"].as_str().unwrap(), &a, q["maxCost"].as_u64().unwrap()).unwrap();
    let r = w.run(&melt).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    let r = if r["_runAfter"].is_string() { w.run(r["_runAfter"].as_str().unwrap()).unwrap() } else { r };
    assert!(r["state"] == "done" || r["minted"]["state"] == "done", "{r}");
    assert_eq!(bal(&w, &b), 300);
    let (ba, bb) = (bal(&w, &a), bal(&w, &b));
    assert!(ba > 0);

    // A new computer: the phrase and the two mints.
    let d3 = tempfile::tempdir().unwrap();
    let fresh = open(d3.path());
    let r = fresh.restore_from_phrase(&words(&w), &[a.clone(), b.clone()], false).unwrap();
    for m in r["mints"].as_array().unwrap() {
        assert_eq!(m["ok"], true, "{r}");
    }
    assert_eq!((bal(&fresh, &a), bal(&fresh, &b)), (ba, bb), "{r}");
    assert_eq!(fresh.overview()["backup"]["needed"], false);
    // It keeps working: new coins don't reuse a restored counter.
    fund(&fresh, &b, 64);
    assert_eq!(bal(&fresh, &b), bb + 64);
    // Restoring again adds nothing twice.
    let r = fresh.restore_from_phrase(&words(&fresh), &[a.clone(), b.clone()], true).unwrap();
    assert_eq!((bal(&fresh, &a), bal(&fresh, &b)), (ba, bb + 64), "{r}");
}

#[test]
fn coins_from_before_the_phrase_are_made_restorable() {
    let Some((a, _b)) = env() else { return };
    let d1 = tempfile::tempdir().unwrap();
    let w = open(d1.path());
    let a = w.add_mint(&a, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    fund(&w, &a, 500);
    drop(w);
    // An older wallet: no seed in the file. Opening it makes one and marks its coins.
    let f = d1.path().join("wallet.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("seed");
    v.as_object_mut().unwrap().remove("counters");
    std::fs::write(&f, v.to_string()).unwrap();
    let w = open(d1.path());
    let b = w.overview()["backup"].clone();
    assert_eq!(b["legacyAmount"]["sat"], 500, "{b}");
    // Not restorable yet: the new phrase finds nothing.
    let d2 = tempfile::tempdir().unwrap();
    let r = open(d2.path()).restore_from_phrase(&words(&w), std::slice::from_ref(&a), false).unwrap();
    assert_eq!(r["mints"][0]["found"], 0, "{r}");
    // Swapped for phrase coins: now it is.
    let r = w.make_restorable().unwrap();
    assert_eq!(r["mints"][0]["ok"], true, "{r}");
    assert_eq!(w.overview()["backup"]["legacyCoins"], 0);
    let kept = bal(&w, &a);
    assert!(kept > 0 && kept <= 500);
    let d3 = tempfile::tempdir().unwrap();
    let fresh = open(d3.path());
    fresh.restore_from_phrase(&words(&w), &[a.clone()], false).unwrap();
    assert_eq!(bal(&fresh, &a), kept);
}

/// Round 2, #1: restore, use, restore, use, restore: the coins made after each restore are
/// found by the next one.
#[test]
fn three_restores_in_a_row_find_every_coin() {
    let Some((a, _)) = env() else { return };
    let d1 = tempfile::tempdir().unwrap();
    let w = open(d1.path());
    let a = w.add_mint(&a, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    fund(&w, &a, 100);
    let phrase = words(&w);
    let mut have = bal(&w, &a);
    for (i, top_up) in [50u64, 25, 0].into_iter().enumerate() {
        let d = tempfile::tempdir().unwrap();
        let next = open(d.path());
        let r: Value = next.restore_from_phrase(&phrase, &[a.clone()], false).unwrap();
        assert_eq!(bal(&next, &a), have, "restore {}: {r}", i + 1);
        if top_up > 0 {
            fund(&next, &a, top_up);
            have += top_up;
            assert_eq!(bal(&next, &a), have);
        }
        std::mem::forget(d);
    }
}
