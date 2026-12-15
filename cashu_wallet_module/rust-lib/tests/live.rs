//! Against a real CDK mint with the private-AI operator as its payment processor:
//!   MINT=http://127.0.0.1:3338 OPERATOR=http://127.0.0.1:8794 cargo test --test live -- --test-threads=1
//! Skipped when MINT is not set.

use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cashu::nuts::SecretKey;
use logos_cashu_wallet::grants::GrantState;
use logos_cashu_wallet::http::{Direct, Http};
use logos_cashu_wallet::wallet::{Route, Wallet, USER};
use serde_json::{json, Value};

fn env() -> Option<(String, String)> {
    let v = (|| Some((std::env::var("MINT").ok()?, std::env::var("OPERATOR").ok()?)))();
    if v.is_none() {
        eprintln!("SKIPPED: set MINT and OPERATOR to run these live tests against real mints");
    }
    v
}

/// Does each exchange for real, but can lose an answer or bend one, like a bad network or a bad mint.
struct Flaky {
    inner: Direct,
    /// Lose the answer of the next call to a path containing this.
    lose: Mutex<Option<String>>,
    /// Corrupt the DLEQ proofs in the next answer to a path containing this.
    bend: Mutex<Option<String>>,
    calls: AtomicUsize,
}

impl Flaky {
    fn new() -> Arc<Flaky> {
        Arc::new(Flaky { inner: Direct::default(), lose: Mutex::new(None), bend: Mutex::new(None), calls: AtomicUsize::new(0) })
    }
}

impl Http for Flaky {
    fn send(&self, method: &str, url: &str, body: Option<&[u8]>, iso: &str) -> Result<(u16, Vec<u8>), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let r = self.inner.send(method, url, body, iso)?;
        let mut lose = self.lose.lock().unwrap();
        if lose.as_deref().is_some_and(|p| url.contains(p)) {
            *lose = None;
            return Err("connection lost (test)".into());
        }
        let mut bend = self.bend.lock().unwrap();
        if bend.as_deref().is_some_and(|p| url.contains(p)) {
            *bend = None;
            let mut v: Value = serde_json::from_slice(&r.1).unwrap();
            for s in v["signatures"].as_array_mut().unwrap() {
                s["dleq"]["s"] = json!("0000000000000000000000000000000000000000000000000000000000000001");
            }
            return Ok((r.0, v.to_string().into_bytes()));
        }
        Ok(r)
    }
}

fn open(dir: &std::path::Path, net: Arc<Flaky>) -> Wallet {
    Wallet::open(dir.join("wallet.json"), net.clone(), net, Arc::new(|_| {})).unwrap()
}

fn get(url: &str) -> Value {
    let (s, b) = Direct::default().send("GET", url, None, "").unwrap();
    assert_eq!(s, 200, "{url}");
    serde_json::from_slice(&b).unwrap()
}

/// A member registered with the operator, claiming this period's allowance into `w`.
fn claim(w: &Wallet, mint: &str, operator: &str) -> Value {
    let member = SecretKey::generate();
    let xonly = hex::encode(&member.public_key().to_bytes()[1..]);
    let (s, _) = Direct::default().send("POST", &format!("{operator}/members"), Some(json!({ "pubkey": xonly }).to_string().as_bytes()), "").unwrap();
    assert_eq!(s, 200);
    let ledger = get(&format!("{operator}/ledger"));
    let (epoch, amount) = (ledger["epoch"].as_u64().unwrap(), ledger["allowance"].as_u64().unwrap());
    let (op, lock) = w.prepare_mint(mint, "allowance", "credit", amount, "private_ai_core").unwrap();
    let sig = member.sign(format!("private-ai/allowance/v1|{epoch}|{amount}|{lock}").as_bytes()).unwrap();
    w.set_mint_extra(&op, "private_ai_core", json!({ "member": xonly, "epoch": epoch, "sig": sig.to_string() })).unwrap();
    w.run(&op).unwrap()
}

fn balance(w: &Wallet, mint: &str) -> u64 {
    w.read(|s| Wallet::balances(&s.mints[mint]).get("credit").copied().unwrap_or(0))
}

#[test]
fn claim_spend_change_reclaim() {
    let Some((mint, operator)) = env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let net = Flaky::new();
    let w = open(dir.path(), net.clone());
    let added = w.add_mint(&mint, Route::Direct).unwrap();
    let mint = added["mint"].as_str().unwrap().to_string();
    assert!(added["units"].as_array().unwrap().iter().any(|u| u == "credit"), "{added}");

    let r = claim(&w, &mint, &operator);
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(balance(&w, &mint), 1000);

    // An app asks; nothing to spend until the user approves.
    let g = w.request_grant("private_ai_core", &mint, "credit", 100, "day", "pays for private AI answers").unwrap();
    assert!(w.spend("private_ai_core", &g.id, 10).is_err());
    assert!(w.spend("other_app", &g.id, 10).is_err());
    w.decide_grant(&g.id, GrantState::Active).unwrap();
    assert!(w.spend("other_app", &g.id, 10).is_err(), "only the app the grant is for");

    let paid = w.spend("private_ai_core", &g.id, 37).unwrap();
    let token = paid["token"].as_str().unwrap().to_string();
    let value = paid["amount"].as_u64().unwrap();
    assert!((37..=40).contains(&value), "{paid}");
    assert_eq!(balance(&w, &mint), 1000 - value);
    assert!(w.spend("private_ai_core", &g.id, 90).is_err(), "over the daily limit");

    // The node: takes the token, keeps 30, gives the rest back as change.
    let node_dir = tempfile::tempdir().unwrap();
    let node = open(node_dir.path(), Flaky::new());
    node.add_mint(&mint, Route::Direct).unwrap();
    let op = node.receive(&token, "node", false, "receive", None, None).unwrap();
    assert_eq!(node.run(&op).unwrap()["amount"].as_u64().unwrap(), value);
    // The same token again: already spent.
    let again = w.receive(&token, USER, false, "receive", None, None).unwrap();
    let r = w.run(&again);
    assert!(r.is_err() || r.as_ref().unwrap()["alreadySpent"] == true, "{r:?}");
    let change = node.send(&mint, "credit", value - 30).unwrap();
    let change = change["token"].as_str().unwrap().to_string();

    let op = w.settle("private_ai_core", &token, &change).unwrap().unwrap();
    assert_eq!(w.run(&op).unwrap()["amount"].as_u64().unwrap(), value - 30);
    assert_eq!(balance(&w, &mint), 970);
    let view = w.app_view("private_ai_core");
    assert_eq!(view["grants"][0]["left"], 70, "{view}");
    assert_eq!(view["pending"].as_array().unwrap().len(), 0);

    // Coins the app never used come back.
    let paid = w.spend("private_ai_core", &g.id, 5).unwrap();
    let op = w.reclaim("private_ai_core", paid["token"].as_str().unwrap()).unwrap();
    w.run(&op).unwrap();
    assert_eq!(balance(&w, &mint), 970);
    assert_eq!(w.app_view("private_ai_core")["grants"][0]["left"], 70);

    // Revoked: no more spending.
    w.decide_grant(&g.id, GrantState::Revoked).unwrap();
    assert!(w.spend("private_ai_core", &g.id, 1).is_err());

    // Everything survives a restart.
    drop(w);
    let w = open(dir.path(), net);
    assert_eq!(balance(&w, &mint), 970);
}

#[test]
fn lost_answers_lose_nothing() {
    let Some((mint, operator)) = env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let net = Flaky::new();
    let w = open(dir.path(), net.clone());
    let mint = w.add_mint(&mint, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();

    // The mint signs the claim but the answer is lost: the wallet asks for the signatures again.
    *net.lose.lock().unwrap() = Some("/v1/mint/allowance".into());
    let r = claim(&w, &mint, &operator);
    assert_eq!(r["restored"], true, "{r}");
    assert_eq!(balance(&w, &mint), 1000);

    // A swap whose answer is lost (taking back a token we made).
    let s = w.send(&mint, "credit", 333).unwrap();
    assert_eq!(balance(&w, &mint), 667);
    let tok = s["token"].as_str().unwrap().to_string();
    *net.lose.lock().unwrap() = Some("/v1/swap".into());
    let op = w.receive(&tok, USER, false, "receive", None, None).unwrap();
    let r = w.run(&op).unwrap();
    assert_eq!(r["restored"], true, "{r}");
    assert_eq!(balance(&w, &mint), 1000);

    // The process dies before an operation is done: it waits on disk, and the next start
    // finishes it.
    let s = w.send(&mint, "credit", 100).unwrap();
    let op = w.receive(s["token"].as_str().unwrap(), USER, false, "receive", None, None).unwrap();
    drop(w);
    let w = open(dir.path(), net);
    assert_eq!(w.interrupted(), vec![op.clone()]);
    w.run(&op).unwrap();
    assert_eq!(balance(&w, &mint), 1000);
    assert!(w.interrupted().is_empty());
}

#[test]
fn a_mint_that_marks_coins_is_refused() {
    let Some((mint, operator)) = env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let net = Flaky::new();
    let w = open(dir.path(), net.clone());
    let mint = w.add_mint(&mint, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    claim(&w, &mint, &operator);
    let t = w.send(&mint, "credit", 333).unwrap()["token"].as_str().unwrap().to_string();
    *net.bend.lock().unwrap() = Some("/v1/swap".into());
    let op = w.receive(&t, USER, false, "receive", None, None).unwrap();
    let e = w.run(&op).unwrap_err();
    assert!(e.contains("does not prove its key"), "{e}");
    // Nothing lost: the swap waits; without the bend it completes from the mint's records.
    assert_eq!(w.interrupted(), vec![op.clone()]);
    // (from the mint's records, or its NUT-19 cached answer to the same request)
    let r = w.run(&op).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(balance(&w, &mint), 1000);
}

#[test]
fn tokens_from_unknown_mints_need_the_user() {
    let Some((mint, operator)) = env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let w = open(dir.path(), Flaky::new());
    let mint = w.add_mint(&mint, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    claim(&w, &mint, &operator);
    let t = w.send(&mint, "credit", 50).unwrap()["token"].as_str().unwrap().to_string();
    let other = tempfile::tempdir().unwrap();
    let w2 = open(other.path(), Flaky::new());
    assert!(w2.receive(&t, "some_app", false, "receive", None, None).unwrap_err().contains("add it first"));
    let op = w2.receive(&t, USER, true, "receive", None, None).unwrap();
    assert_eq!(w2.run(&op).unwrap()["amount"], 50);
    let _ = cashu::nuts::Token::from_str(&t).unwrap();
}

/// PA-4: a token partly redeemed elsewhere. The wallet keeps what is left instead of retrying a
/// swap the mint refuses forever.
#[test]
fn a_partly_spent_token_keeps_what_is_left() {
    let Some((mint, operator)) = env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let w = open(dir.path(), Flaky::new());
    let mint = w.add_mint(&mint, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
    claim(&w, &mint, &operator);
    // 7 = 4 + 2 + 1: three coins in one token.
    let tok = w.send(&mint, "credit", 7).unwrap()["token"].as_str().unwrap().to_string();
    let t = cashu::nuts::Token::from_str(&tok).unwrap();
    let keysets = w.read(|s| s.mints[&mint].keysets.clone());
    let proofs = t.proofs(&keysets).unwrap();
    assert!(proofs.len() >= 2, "{proofs:?}");
    // Somebody redeems one of its coins first.
    let first = cashu::nuts::Token::new(t.mint_url().unwrap(), vec![proofs[0].clone()], None, t.unit().unwrap());
    let thief_dir = tempfile::tempdir().unwrap();
    let thief = open(thief_dir.path(), Flaky::new());
    thief.add_mint(&mint, Route::Direct).unwrap();
    let op = thief.receive(&first.to_string(), USER, false, "receive", None, None).unwrap();
    let stolen = u64::from(proofs[0].amount);
    thief.run(&op).unwrap();
    // Receiving the whole token: the rest comes in, the stolen part is written down as lost.
    let before = balance(&w, &mint);
    let op = w.receive(&tok, USER, false, "receive", None, None).unwrap();
    let r = w.run(&op).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(balance(&w, &mint), before + 7 - stolen, "{r}");
    assert!(w.interrupted().is_empty(), "no operation left stuck");
    let lost = w.read(|s| s.history.iter().find(|h| h.kind == "lost").map(|h| h.amount));
    assert_eq!(lost, Some(stolen));
}
