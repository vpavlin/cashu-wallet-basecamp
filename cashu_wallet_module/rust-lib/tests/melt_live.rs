//! Paying Lightning invoices and moving sats between two real CDK mints with the fake Lightning
//! backend (it "pays" any invoice; the invoice's description can make a payment fail):
//!   MINT_A=http://127.0.0.1:3401 MINT_B=http://127.0.0.1:3402 cargo test --no-default-features --test melt_live -- --test-threads=1
//! Skipped when MINT_A is not set.

use std::sync::{Arc, Mutex};

use logos_cashu_wallet::http::{Direct, Http};
use logos_cashu_wallet::wallet::{Route, Wallet, USER};
use serde_json::{json, Value};

fn env() -> Option<(String, String)> {
    let v = (|| Some((std::env::var("MINT_A").ok()?, std::env::var("MINT_B").ok()?)))();
    if v.is_none() {
        eprintln!("SKIPPED: set MINT_A and MINT_B to run these live tests against real mints");
    }
    v
}

/// Real exchanges, but the answer of the next call to a path containing `lose` is lost.
#[derive(Default)]
struct Lossy {
    inner: Direct,
    lose: Mutex<Option<String>>,
}

impl Http for Lossy {
    fn send(&self, method: &str, url: &str, body: Option<&[u8]>, iso: &str) -> Result<(u16, Vec<u8>), String> {
        let r = self.inner.send(method, url, body, iso)?;
        let mut lose = self.lose.lock().unwrap();
        if lose.as_deref().is_some_and(|p| url.contains(p)) {
            *lose = None;
            return Err("connection lost (test)".into());
        }
        Ok(r)
    }
}

fn setup() -> Option<(Wallet, Arc<Lossy>, String, String, tempfile::TempDir)> {
    let (a, b) = env()?;
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(Lossy::default());
    let w = Wallet::open(dir.path().join("wallet.json"), net.clone(), net.clone(), Arc::new(|_| {})).unwrap();
    let a = w.add_mint(&a, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    let b = w.add_mint(&b, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    // The fake backend pays its own invoices a moment after the quote.
    let (op, _) = w.prepare_mint(&a, "bolt11", "sat", 1000, USER).unwrap();
    let r = w.run(&op).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    Some((w, net, a, b, dir))
}

fn bal(w: &Wallet, mint: &str) -> u64 {
    w.read(|s| Wallet::balances(&s.mints[mint]).get("sat").copied().unwrap_or(0))
}

/// An invoice from mint `b` (a mint quote), with `description`.
fn invoice(w: &Wallet, b: &str, amount: u64, description: Option<Value>) -> (String, String) {
    let (op, _) = w.prepare_mint(b, "bolt11", "sat", amount, USER).unwrap();
    if let Some(d) = description {
        w.set_mint_extra(&op, USER, json!({ "description": d.to_string() })).unwrap();
    }
    let r = w.mint_invoice(&op).unwrap();
    (op, r["request"].as_str().unwrap_or_else(|| panic!("no invoice: {r}")).to_string())
}

#[test]
fn moving_sats_to_another_mint() {
    let Some((w, _net, a, b, _d)) = setup() else { return };
    assert_eq!(bal(&w, &a), 1000);
    let (melt, mint_op, q) = w.prepare_move(&a, &b, "sat", 300).unwrap();
    assert_eq!(q["amount"], 300, "{q}");
    let held = 1000 - bal(&w, &a);
    assert!(held >= 300 + q["feeReserve"].as_u64().unwrap(), "the coins sit in the operation: {held}");
    let r = w.run(&melt).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(r["minted"]["state"], "done", "the other mint issued the coins: {r}");
    assert_eq!(bal(&w, &b), 300);
    let cost = r["cost"].as_u64().unwrap();
    assert_eq!(bal(&w, &a), 1000 - cost, "{r}");
    assert!(cost < 300 + q["feeReserve"].as_u64().unwrap() + 5, "unused reserve came back as change: {r}");
    assert!(w.read(|s| s.ops.is_empty()), "nothing left waiting");
    let _ = mint_op;
    let h = w.read(|s| s.history.iter().map(|h| h.kind.clone()).collect::<Vec<_>>());
    assert!(h.contains(&"paid".to_string()), "{h:?}");
}

#[test]
fn a_lost_payment_answer_still_brings_the_change() {
    let Some((w, net, a, b, _d)) = setup() else { return };
    let (_, inv) = invoice(&w, &b, 100, None);
    let (op, q) = w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap();
    *net.lose.lock().unwrap() = Some("/v1/melt/bolt11".into());
    let mut r = w.run(&op);
    // The fake backend may still be "paying": look again until it settles.
    for _ in 0..10 {
        if r.as_ref().is_ok_and(|v| v["state"] == "done") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(700));
        r = w.run(&op);
    }
    let r = r.unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(bal(&w, &a), 1000 - r["cost"].as_u64().unwrap());
    assert!(r["cost"].as_u64().unwrap() < 100 + q["feeReserve"].as_u64().unwrap() + 5, "change restored: {r}");
}

#[test]
fn a_failed_payment_gives_the_coins_back() {
    let Some((w, _net, a, b, _d)) = setup() else { return };
    // cdk's fake wallet reads what to do from the invoice description.
    let fail = json!({ "pay_invoice_state": "FAILED", "check_payment_state": "FAILED", "pay_err": false, "check_err": false });
    let (_, inv) = invoice(&w, &b, 50, Some(fail));
    let (op, _) = w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap();
    assert!(bal(&w, &a) < 1000);
    let r = w.run(&op);
    assert!(r.as_ref().is_err_and(|e| e.contains("back in the wallet")), "{r:?}");
    assert_eq!(bal(&w, &a), 1000);
    assert!(w.read(|s| !s.ops.iter().any(|o| o.id == op)));
}

#[test]
fn refuses_what_it_cant_pay() {
    let Some((w, _net, a, b, _d)) = setup() else { return };
    let (_, inv) = invoice(&w, &b, 5000, None);
    let e = w.prepare_melt(&a, "sat", &inv, 100_000, None).unwrap_err();
    assert!(e.contains("not enough"), "{e}");
    let (_, inv) = invoice(&w, &b, 500, None);
    let e = w.prepare_melt(&a, "sat", &inv, 100, None).unwrap_err();
    assert!(e.contains("more than 100"), "{e}");
    assert!(w.prepare_melt(&a, "sat", "not an invoice", 100, None).is_err());
    assert!(w.prepare_move(&a, &a, "sat", 10).is_err());
    assert_eq!(bal(&w, &a), 1000, "nothing taken");
    assert!(w.read(|s| s.ops.iter().all(|o| o.mint == b)), "only the unpaid invoices at b wait");
}

#[test]
fn a_pending_payment_keeps_its_coins_across_a_restart() {
    let Some((w, net, a, b, d)) = setup() else { return };
    // The mint can't tell yet whether the Lightning payment went through.
    let pending = json!({ "pay_invoice_state": "PENDING", "check_payment_state": "PENDING", "pay_err": false, "check_err": false });
    let (_, inv) = invoice(&w, &b, 40, Some(pending));
    let (op, _) = w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap();
    let r = w.run(&op).unwrap();
    assert_eq!(r["state"], "pending", "{r}");
    let after = bal(&w, &a);
    assert!(1000 - after >= 40, "the coins wait in the operation");
    // The process stops; the next start finds the payment still open, and neither pays twice
    // nor gives the coins back while the mint holds them.
    drop(w);
    let w = Wallet::open(d.path().join("wallet.json"), net.clone(), net, Arc::new(|_| {})).unwrap();
    assert!(w.interrupted().contains(&op));
    let r = w.run(&op).unwrap();
    assert_eq!(r["state"], "pending", "{r}");
    assert_eq!(bal(&w, &a), after);
    let ov = w.overview();
    assert!(ov["operations"].as_array().unwrap().iter().any(|o| o["id"] == op.as_str() && o["kind"] == "pay"), "{ov}");
}

#[test]
fn a_move_is_quoted_before_it_is_paid() {
    let Some((w, _net, a, b, _d)) = setup() else { return };
    let q = w.quote_move(&a, &b, "sat", 200).unwrap();
    assert_eq!(q["amount"], 200, "{q}");
    let max = q["maxCost"].as_u64().unwrap();
    assert!(max >= 200 + q["feeReserve"].as_u64().unwrap(), "{q}");
    assert_eq!(bal(&w, &a), 1000, "nothing taken by the quote");
    let op = q["operation"].as_str().unwrap();
    // Less than the quoted cost is refused, and nothing is taken.
    assert!(w.confirm_move(op, &a, 200).unwrap_err().contains("more than 200"));
    assert_eq!(bal(&w, &a), 1000);
    let melt = w.confirm_move(op, &a, max).unwrap();
    // The same move can't be paid twice.
    assert!(w.confirm_move(op, &a, max).is_err());
    let r = w.run(&melt).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(r["minted"]["state"], "done", "{r}");
    assert_eq!(bal(&w, &b), 200);
    assert!(r["cost"].as_u64().unwrap() <= max, "{r}");
    // Running it again (a stale retry) changes nothing.
    let before = (bal(&w, &a), bal(&w, &b));
    assert!(w.run(&melt).is_err());
    assert_eq!((bal(&w, &a), bal(&w, &b)), before);
    assert!(w.read(|s| s.ops.is_empty()));
}

#[test]
fn a_paid_invoice_is_not_paid_again() {
    let Some((w, _net, a, b, _d)) = setup() else { return };
    let (_, inv) = invoice(&w, &b, 40, None);
    let (op, _) = w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap();
    assert!(w.prepare_melt(&a, "sat", &inv, 1000, None).unwrap_err().contains("already being paid"));
    assert_eq!(w.run(&op).unwrap()["state"], "done");
    assert!(w.quote_invoice(&a, "sat", &inv).unwrap_err().contains("already paid"));
}
