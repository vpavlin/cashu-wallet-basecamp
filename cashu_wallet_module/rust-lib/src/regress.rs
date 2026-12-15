//! Regression tests for the 0.2.0 review findings, on an in-memory mint.
use super::*;
use cashu::dhke::{sign_message, verify_message};
use cashu::nuts::Keys;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

const URL: &str = "https://mint.test";

#[derive(Default)]
struct MS {
    signed: HashMap<String, BlindSignature>,
    spent: HashSet<String>,
    quotes: HashMap<String, (u64, String)>, // amount, state
    auto_pay: bool,
    /// swap: perform it but answer 500 (lost answer)
    lose_swap_answer: bool,
    /// fail the next N restore calls with 500
    fail_restore: usize,
    /// after this many checkstates, answer 500
    checkstate_budget: Option<usize>,
    /// checkstate answers with no states at all
    empty_states: bool,
}

struct Mock {
    ks: BTreeMap<u64, SecretKey>,
    keys: Keys,
    id: Id,
    s: Mutex<MS>,
    swaps: AtomicUsize,
    checkstates: AtomicUsize,
}

fn bad(d: &str) -> Result<(u16, Vec<u8>), String> {
    Ok((400, json!({ "detail": d, "code": 10000 }).to_string().into_bytes()))
}
fn okj(v: Value) -> Result<(u16, Vec<u8>), String> {
    Ok((200, v.to_string().into_bytes()))
}

impl Mock {
    fn new() -> Arc<Mock> {
        let mut ks = BTreeMap::new();
        let mut pk = BTreeMap::new();
        for i in 0..24 {
            let k = SecretKey::generate();
            pk.insert(Amount::from(1u64 << i), k.public_key());
            ks.insert(1u64 << i, k);
        }
        let keys = Keys::new(pk);
        let id = Id::v1_from_keys(&keys);
        Arc::new(Mock { ks, keys, id, s: Mutex::new(MS::default()), swaps: AtomicUsize::new(0), checkstates: AtomicUsize::new(0) })
    }
    fn sign(&self, s: &mut MS, outs: &[BlindedMessage]) -> Result<Vec<BlindSignature>, String> {
        let mut v = vec![];
        for o in outs {
            let k = &self.ks[&u64::from(o.amount)];
            let c = sign_message(k, &o.blinded_secret).unwrap();
            let sig = BlindSignature::new(o.amount, c, self.id, &o.blinded_secret, k).unwrap();
            s.signed.insert(o.blinded_secret.to_hex(), sig.clone());
            v.push(sig);
        }
        Ok(v)
    }
}

impl Http for Mock {
    fn send(&self, method: &str, url: &str, body: Option<&[u8]>, _i: &str) -> Result<(u16, Vec<u8>), String> {
        let path = url.strip_prefix(URL).unwrap().to_string();
        let b: Value = body.map(|b| serde_json::from_slice(b).unwrap()).unwrap_or(Value::Null);
        let mut s = self.s.lock().unwrap();
        match (method, path.as_str()) {
            ("GET", "/v1/info") => okj(json!({ "name": "mock" })),
            ("GET", "/v1/keysets") => okj(json!({ "keysets": [{ "id": self.id, "unit": "sat", "active": true, "input_fee_ppk": 0 }] })),
            ("GET", p) if p.starts_with("/v1/keys/") => okj(json!({ "keysets": [{ "id": self.id, "unit": "sat", "keys": self.keys }] })),
            ("POST", "/v1/mint/quote/bolt11") => {
                let q = random_id();
                let st = if s.auto_pay { "PAID" } else { "UNPAID" };
                s.quotes.insert(q.clone(), (b["amount"].as_u64().unwrap(), st.into()));
                okj(json!({ "quote": q, "request": format!("lnbcrt{q}"), "state": st, "expiry": null }))
            }
            ("GET", p) if p.starts_with("/v1/mint/quote/bolt11/") => {
                let q = p.rsplit('/').next().unwrap();
                let (a, st) = s.quotes[q].clone();
                okj(json!({ "quote": q, "amount": a, "state": st, "request": "lnbcrt" }))
            }
            ("POST", "/v1/mint/bolt11") => {
                let q = b["quote"].as_str().unwrap().to_string();
                let outs: Vec<BlindedMessage> = serde_json::from_value(b["outputs"].clone()).unwrap();
                let (_, st) = s.quotes[&q].clone();
                if st != "PAID" {
                    return bad("quote not paid");
                }
                if outs.iter().any(|o| s.signed.contains_key(&o.blinded_secret.to_hex())) {
                    return bad("Blinded Message is already signed");
                }
                let sigs = self.sign(&mut s, &outs)?;
                s.quotes.get_mut(&q).unwrap().1 = "ISSUED".into();
                okj(json!({ "signatures": sigs }))
            }
            ("POST", "/v1/swap") => {
                self.swaps.fetch_add(1, Ordering::SeqCst);
                let ins: Vec<Proof> = serde_json::from_value(b["inputs"].clone()).unwrap();
                let outs: Vec<BlindedMessage> = serde_json::from_value(b["outputs"].clone()).unwrap();
                for p in &ins {
                    let k = &self.ks[&u64::from(p.amount)];
                    if verify_message(k, p.c, &p.secret.to_bytes()).is_err() {
                        return bad("could not verify proof");
                    }
                    if s.spent.contains(&p.y().unwrap().to_hex()) {
                        return bad("Token already spent");
                    }
                }
                if outs.iter().any(|o| s.signed.contains_key(&o.blinded_secret.to_hex())) {
                    return bad("Blinded Message is already signed");
                }
                if sum(&ins) != outs.iter().map(|o| u64::from(o.amount)).sum::<u64>() {
                    return bad("unbalanced");
                }
                for p in &ins {
                    s.spent.insert(p.y().unwrap().to_hex());
                }
                let sigs = self.sign(&mut s, &outs)?;
                if s.lose_swap_answer {
                    return Ok((500, b"gateway timeout".to_vec()));
                }
                okj(json!({ "signatures": sigs }))
            }
            ("POST", "/v1/restore") => {
                if s.fail_restore > 0 {
                    s.fail_restore -= 1;
                    return Ok((503, b"tor circuit".to_vec()));
                }
                let outs: Vec<BlindedMessage> = serde_json::from_value(b["outputs"].clone()).unwrap();
                let mut o2 = vec![];
                let mut sg = vec![];
                for o in outs {
                    if let Some(sig) = s.signed.get(&o.blinded_secret.to_hex()) {
                        o2.push(o.clone());
                        sg.push(sig.clone());
                    }
                }
                okj(json!({ "outputs": o2, "signatures": sg }))
            }
            ("POST", "/v1/checkstate") => {
                let n = self.checkstates.fetch_add(1, Ordering::SeqCst);
                if s.checkstate_budget.is_some_and(|m| n >= m) {
                    return Ok((500, b"stop".to_vec()));
                }
                if s.empty_states {
                    return okj(json!({ "states": [] }));
                }
                let st: Vec<Value> = b["Ys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|y| {
                        let sp = s.spent.contains(y.as_str().unwrap());
                        json!({ "Y": y, "state": if sp { "SPENT" } else { "UNSPENT" }, "witness": null })
                    })
                    .collect();
                okj(json!({ "states": st }))
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

fn wallet(d: &tempfile::TempDir, name: &str, m: &Arc<Mock>) -> Wallet {
    let w = Wallet::open(d.path().join(name), m.clone(), m.clone(), Arc::new(|_: &str| {})).unwrap();
    w.add_mint(URL, Route::Tor).unwrap();
    w
}
fn bal(w: &Wallet) -> u64 {
    w.read(|s| sum(&s.mints[URL].proofs))
}
fn mint(w: &Wallet, m: &Arc<Mock>, amount: u64) -> Value {
    m.s.lock().unwrap().auto_pay = true;
    let (op, _) = w.prepare_mint(URL, "bolt11", "sat", amount, USER).unwrap();
    w.run(&op).unwrap()
}
fn words(w: &Wallet) -> String {
    w.backup_phrase().unwrap()["words"].as_str().unwrap().to_string()
}

fn counter(w: &Wallet, m: &Arc<Mock>) -> u32 {
    w.read(|s| s.counters.get(&m.id.to_string()).copied().unwrap_or(0))
}

#[test]
fn an_unpaid_invoice_takes_no_counters_and_restore_finds_later_coins() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    let (unpaid, _) = a.prepare_mint(URL, "bolt11", "sat", 10_000, USER).unwrap();
    a.mint_invoice(&unpaid).unwrap();
    assert_eq!(counter(&a, &m), 0, "an unpaid invoice reserved counters");
    mint(&a, &m, 64);
    assert_eq!(bal(&a), 64);
    let b = wallet(&d, "b.json", &m);
    let r = b.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    assert_eq!(bal(&b), 64, "{r}");
}

#[test]
fn split_and_gap_fit_together() {
    for t in [1_000_000_000u64, 1_000_000, 10_000, 4095] {
        let n = split(t).len();
        assert!(n <= SPLIT_MOST + 7 + 64, "{t}: {n}");
        assert!(n + 64 < (RESTORE_BATCH * RESTORE_GAP_BATCHES) as usize / 2);
    }
}

#[test]
fn after_a_restore_new_coins_never_reuse_the_phrases_counters() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let a_secrets: BTreeSet<String> = a.read(|s| s.mints[URL].proofs.iter().map(|p| p.secret.to_string()).collect());
    let b = wallet(&d, "b.json", &m);
    b.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    mint(&b, &m, 10_000);
    mint(&b, &m, 64);
    let b_secrets: BTreeSet<String> = b.read(|s| s.mints[URL].proofs.iter().map(|p| p.secret.to_string()).collect());
    assert_eq!(a_secrets.intersection(&b_secrets).count(), a_secrets.len(), "B holds A's restored coins");
    assert_eq!(bal(&b), 64 + 10_000 + 64);
    let stranded = m.s.lock().unwrap().quotes.values().filter(|(_, st)| st == "PAID").count();
    assert_eq!(stranded, 0, "a paid quote was never issued");
}

#[test]
fn a_restore_that_fails_at_a_mint_is_finished_before_the_next_coins_there() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let b = wallet(&d, "b.json", &m);
    m.s.lock().unwrap().fail_restore = 1;
    let r = b.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    assert_eq!(r["mints"][0]["ok"], false, "{r}");
    assert_eq!(bal(&b), 0);
    // The next top-up looks the phrase up first, then mints past it.
    mint(&b, &m, 32);
    assert_eq!(bal(&b), 64 + 32);
    assert!(counter(&b, &m) >= RESTORE_BATCH * RESTORE_GAP_BATCHES);
}

#[test]
fn counters_are_written_down_batch_by_batch() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let b = wallet(&d, "b.json", &m);
    // The scan works, then the NUT-07 check fails: the counters still moved.
    m.s.lock().unwrap().checkstate_budget = Some(0);
    let r = b.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    assert_eq!(r["mints"][0]["ok"], false, "{r}");
    assert!(counter(&b, &m) >= RESTORE_BATCH * RESTORE_GAP_BATCHES, "counter {}", counter(&b, &m));
}

#[test]
fn outputs_the_mint_already_signed_are_looked_up_and_minted_past() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let b = wallet(&d, "b.json", &m);
    b.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    // A wallet restored by 0.2.0 with its counters back at 0 (the S1 state).
    b.change(|s| {
        s.counters.clear();
        s.mints.get_mut(URL).unwrap().proofs.clear();
        Ok(())
    })
    .unwrap();
    let r = mint(&b, &m, 32);
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(bal(&b), 64 + 32, "{r} {:?}", b.read(|s| s.history.iter().map(|h| (h.kind.clone(), h.amount)).collect::<Vec<_>>()));
    assert_eq!(m.s.lock().unwrap().quotes.values().filter(|(_, st)| st == "PAID").count(), 0);
}

#[test]
fn a_forged_token_is_swapped_once_and_dropped() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let p: Proof = serde_json::from_value(json!({ "amount": 8, "id": m.id, "secret": "forged", "C": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" })).unwrap();
    let t = encode(URL, "sat", &[p]).unwrap();
    let op = w.receive(&t, "some_app", false, "receive", None, None).unwrap();
    let r = w.run(&op);
    assert!(r.is_err(), "{r:?}");
    assert_eq!(m.swaps.load(Ordering::SeqCst), 1);
    assert!(w.read(|s| s.ops.is_empty()));
}

#[test]
fn a_lost_swap_answer_and_a_failed_lookup_keep_the_operation() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let t = a.send(URL, "sat", 64).unwrap()["token"].as_str().unwrap().to_string();
    let b = wallet(&d, "b.json", &m);
    {
        let mut s = m.s.lock().unwrap();
        s.lose_swap_answer = true;
        s.fail_restore = 1;
    }
    let op = b.receive(&t, USER, false, "receive", None, None).unwrap();
    assert!(b.run(&op).is_err());
    assert!(b.read(|s| s.ops.iter().any(|o| o.id == op)), "the operation was dropped");
    m.s.lock().unwrap().lose_swap_answer = false;
    let r = b.run(&op).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(bal(&b), 64);
}

#[test]
fn no_states_decide_nothing() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let t = a.send(URL, "sat", 64).unwrap()["token"].as_str().unwrap().to_string();
    let b = wallet(&d, "b.json", &m);
    {
        let mut s = m.s.lock().unwrap();
        s.lose_swap_answer = true;
        s.empty_states = true;
    }
    let op = b.receive(&t, USER, false, "receive", None, None).unwrap();
    assert!(b.run(&op).is_err());
    assert!(b.read(|s| s.ops.iter().any(|o| o.id == op)));
}

#[test]
fn a_rescan_does_not_credit_a_token_still_out() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    let t = w.send(URL, "sat", 32).unwrap();
    assert!(t["token"].is_string());
    assert_eq!(bal(&w), 32);
    let ws = words(&w);
    w.restore_from_phrase(&ws, &[URL.into()], true).unwrap();
    assert_eq!(bal(&w), 32);
}

#[test]
fn coins_are_credited_once() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 8);
    let p = w.read(|s| s.mints[URL].proofs[0].clone());
    let added = w.change(|s| Wallet::add_coins(s, URL, vec![p.clone(), p.clone()])).unwrap();
    assert_eq!(added, 0);
    assert_eq!(bal(&w), 8);
}

#[test]
fn one_restore_at_a_time_and_no_coins_made_meanwhile() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let ws = words(&w);
    w.restoring.store(true, Ordering::SeqCst);
    assert!(w.restore_from_phrase(&ws, &[URL.into()], true).unwrap_err().contains("already running"));
    m.s.lock().unwrap().auto_pay = true;
    let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
    assert!(w.run(&op).unwrap_err().contains("restore is running"));
    w.restoring.store(false, Ordering::SeqCst);
    assert_eq!(w.run(&op).unwrap()["state"], "done");
}

#[test]
fn a_mint_without_the_phrases_coins_is_not_kept() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let fresh = wallet(&d, "f.json", &m);
    let w = Wallet::open(d.path().join("w.json"), m.clone(), m.clone(), Arc::new(|_: &str| {})).unwrap();
    let r = w.restore_from_phrase(&words(&fresh), &[URL.into()], false).unwrap();
    assert_eq!(r["mints"][0]["kept"], false, "{r}");
    assert!(w.read(|s| s.mints.is_empty()));
}

#[test]
fn a_mint_with_a_swap_under_way_is_not_removed_even_forced() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let t = a.send(URL, "sat", 64).unwrap()["token"].as_str().unwrap().to_string();
    let b = wallet(&d, "b.json", &m);
    b.receive(&t, USER, false, "receive", None, None).unwrap();
    assert!(b.remove_mint(URL, true).is_err());
}

#[test]
fn reasons_lose_bidi_and_secrets_stay_out_of_debug() {
    assert_eq!(clean_text("pay \u{202e}tsoh\u{2066} now\u{200b}", 100), "pay tsoh now");
    let s = crate::seed::SeedInfo::generate(0).unwrap();
    let dbg = format!("{s:?}");
    assert!(!dbg.contains(s.words.as_deref().unwrap()), "{dbg}");
    assert!(!dbg.contains(&s.seed));
}
