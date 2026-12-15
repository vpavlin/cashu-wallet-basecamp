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

/// A refusal as CDK 0.18.8 words it (round 3, #1: the mock used to say "already signed", which
/// no real mint says).
fn bad(d: &str, code: u64) -> Result<(u16, Vec<u8>), String> {
    Ok((400, json!({ "detail": d, "code": code }).to_string().into_bytes()))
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
                    return bad("Quote not paid", 20001);
                }
                if outs.iter().any(|o| s.signed.contains_key(&o.blinded_secret.to_hex())) {
                    // What CDK answers a mint with outputs it signed before.
                    return bad("Invoice already paid or pending", 20006);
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
                    let Some(k) = self.ks.get(&u64::from(p.amount)) else { return bad("Token not verified", 10003) };
                    if verify_message(k, p.c, &p.secret.to_bytes()).is_err() {
                        return bad("Token not verified", 10003);
                    }
                    if s.spent.contains(&p.y().unwrap().to_hex()) {
                        return bad("Token already spent", 11001);
                    }
                }
                if outs.iter().any(|o| s.signed.contains_key(&o.blinded_secret.to_hex())) {
                    return bad("Duplicate outputs", 11008);
                }
                if sum(&ins) != outs.iter().map(|o| u64::from(o.amount)).sum::<u64>() {
                    return bad("Transaction unbalanced", 11002);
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
    // And the coins made after the lookup are within what the next restore sees.
    let c = wallet(&d, "c.json", &m);
    c.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    assert_eq!(bal(&c), 64 + 32);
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
    // A lookup cut short is finished before any new output, and then rewinds to the phrase's
    // last coin (round 2, #1).
    assert!(b.read(|s| s.scan_floor.contains_key(URL)));
    m.s.lock().unwrap().checkstate_budget = None;
    mint(&b, &m, 32);
    assert_eq!(bal(&b), 64 + 32);
    assert!(b.read(|s| s.scan_floor.is_empty()));
    assert!(counter(&b, &m) < RESTORE_BATCH, "counter {}", counter(&b, &m));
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
    w.s.lock().unwrap().restoring = true;
    assert!(w.restore_from_phrase(&ws, &[URL.into()], true).unwrap_err().contains("already running"));
    m.s.lock().unwrap().auto_pay = true;
    let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
    assert!(w.run(&op).unwrap_err().contains("restore is running"));
    w.s.lock().unwrap().restoring = false;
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

// ---- round 2 (review of 0.2.1) ----

fn forged(m: &Arc<Mock>, i: usize, amount: u64) -> String {
    let p: Proof = serde_json::from_value(json!({ "amount": amount, "id": m.id, "secret": format!("forged{i}"), "C": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" })).unwrap();
    encode(URL, "sat", &[p]).unwrap()
}

/// #1: the reviewer's probe, a restore three times over with coins made in between.
#[test]
fn coins_made_after_a_restore_are_found_by_the_next_restore() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let b = wallet(&d, "b.json", &m);
    b.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    assert!(counter(&b, &m) < RESTORE_BATCH, "the counter stayed at the lookup's end: {}", counter(&b, &m));
    mint(&b, &m, 32);
    assert_eq!(bal(&b), 96);
    let c = wallet(&d, "c.json", &m);
    c.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    assert_eq!(bal(&c), 96);
    mint(&c, &m, 1000);
    let e = wallet(&d, "e.json", &m);
    let r = e.restore_from_phrase(&words(&a), &[URL.into()], false).unwrap();
    assert_eq!(bal(&e), 1096, "{r}");
    // Each restore of the same phrase into the wallet that has it keeps its counter.
    let before = counter(&e, &m);
    e.restore_from_phrase(&words(&a), &[URL.into()], true).unwrap();
    assert_eq!(counter(&e, &m), before);
    assert_eq!(bal(&e), 1096);
}

/// #1: the lookup never rewinds below counters an operation under way holds.
#[test]
fn a_lookup_does_not_rewind_below_an_operation_under_way() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 8);
    // An operation's outputs reserved, never sent (like a swap waiting for its retry).
    let held = a.outputs(m.id, &[1, 2, 4], false).unwrap();
    let hi = counter(&a, &m);
    a.change(|s| {
        s.ops.push(Op { id: "x".into(), mint: URL.into(), unit: "sat".into(), amount: 7, outputs: held.clone(), kind: OpKind::Swap { inputs: vec![], purpose: "receive".into(), settles: None }, app: USER.into(), grant: None, created_at: 0, error: None });
        Ok(())
    })
    .unwrap();
    a.rescan_locked(URL).unwrap();
    assert_eq!(counter(&a, &m), hi);
}

/// #2: the reviewer's probe: an app hands in forged tokens; the counters come back, and the
/// coins made after are restorable. After `MAX_REFUSED` refusals the app is turned away.
#[test]
fn an_app_with_no_grant_cannot_hide_later_coins_from_restore() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 8);
    let c0 = counter(&w, &m);
    for i in 0..MAX_REFUSED {
        let op = w.receive(&forged(&m, i, 1 << 23), "evil_app", false, "receive", None, None).unwrap();
        assert!(w.run(&op).is_err());
        assert_eq!(counter(&w, &m), c0, "a refused receive kept its counters");
    }
    assert!(w.receive(&forged(&m, 99, 1 << 23), "evil_app", false, "receive", None, None).unwrap_err().contains("too many"));
    // The user is not limited by an app's refusals.
    let op = w.receive(&forged(&m, 100, 8), USER, false, "receive", None, None).unwrap();
    assert!(w.run(&op).is_err());
    mint(&w, &m, 64);
    assert_eq!(bal(&w), 72);
    let r = wallet(&d, "r.json", &m);
    let out = r.restore_from_phrase(&words(&w), &[URL.into()], false).unwrap();
    assert_eq!(bal(&r), 72, "{out}");
}

/// #2: an app's receive makes at most 64 outputs.
#[test]
fn an_apps_receive_makes_few_outputs() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let op = w.receive(&forged(&m, 0, 1 << 23), "some_app", false, "receive", None, None).unwrap();
    let n = w.read(|s| s.ops.iter().find(|o| o.id == op).unwrap().outputs.len());
    assert!(n <= 64, "{n}");
}

/// #2: a spent token handed in gives its counters back too.
#[test]
fn a_spent_token_gives_its_counters_back() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let t = a.send(URL, "sat", 16).unwrap()["token"].as_str().unwrap().to_string();
    let b = wallet(&d, "b.json", &m);
    let op = b.receive(&t, USER, false, "receive", None, None).unwrap();
    b.run(&op).unwrap();
    let c = wallet(&d, "c.json", &m);
    let op = c.receive(&t, "app", false, "receive", None, None).unwrap();
    let r = c.run(&op).unwrap();
    assert_eq!(r["alreadySpent"], true, "{r}");
    assert_eq!(counter(&c, &m), 0);
}

/// #2: counters given back below an operation still under way wait until it is done.
#[test]
fn given_back_counters_step_back_only_from_the_top() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let a = w.outputs(m.id, &[1, 1], false).unwrap();
    let b = w.outputs(m.id, &[1, 1, 1], false).unwrap();
    assert_eq!(counter(&w, &m), 5);
    w.change(|s| {
        Wallet::give_back(s, &a);
        Ok(())
    })
    .unwrap();
    assert_eq!(counter(&w, &m), 5, "stepped back under outputs still held");
    w.change(|s| {
        Wallet::give_back(s, &b);
        Ok(())
    })
    .unwrap();
    assert_eq!(counter(&w, &m), 0);
    assert!(w.read(|s| s.spare.is_empty()));
    // Another seed's outputs are never given back to this one.
    let mut other = w.outputs(m.id, &[1], false).unwrap();
    other[0].seed = Some("someone-else".into());
    w.change(|s| {
        Wallet::give_back(s, &other);
        Ok(())
    })
    .unwrap();
    assert_eq!(counter(&w, &m), 1);
}

/// #3: outputs made just before a restore switched the seed count as legacy.
#[test]
fn outputs_of_a_replaced_seed_are_legacy() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    let w = wallet(&d, "w.json", &m);
    let outs = w.outputs(m.id, &[1, 2], false).unwrap();
    w.restore_from_phrase(&words(&a), &[URL.into()], true).unwrap();
    let op = Op { id: "y".into(), mint: URL.into(), unit: "sat".into(), amount: 3, outputs: outs, kind: OpKind::Swap { inputs: vec![], purpose: "receive".into(), settles: None }, app: USER.into(), grant: None, created_at: 0, error: None };
    w.add_op(op, &[]).unwrap();
    assert!(w.read(|s| s.ops[0].outputs.iter().all(|o| !o.det)));
}

/// #3: no outputs from a keyset while it is looked up.
#[test]
fn no_outputs_while_a_keyset_is_looked_up() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    w.s.lock().unwrap().scanning.insert(m.id.to_string());
    assert_eq!(w.outputs(m.id, &[1], false).unwrap_err(), LOOKING_UP);
}

// ---- round 3 (review of 0.2.2) ----

/// Moves a wallet's counter back, as if the phrase had been used past it elsewhere.
fn set_counter(w: &Wallet, m: &Arc<Mock>, c: u32) {
    w.change(|s| {
        s.counters.insert(m.id.to_string(), c);
        Ok(())
    })
    .unwrap();
}

/// #1 (probe p3): a good token whose outputs collide with counters the mint signed before
/// ("Duplicate outputs", 11008) is received past them, not dropped; the counters aren't given back.
#[test]
fn a_good_token_is_never_dropped_for_signed_outputs() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 1000);
    let other = wallet(&d, "o.json", &m);
    mint(&other, &m, 200);
    let t = other.send(URL, "sat", 77).unwrap()["token"].as_str().unwrap().to_string();
    let signed = counter(&w, &m);
    set_counter(&w, &m, signed - 20);
    let op = w.receive(&t, USER, false, "receive", None, None).unwrap();
    let r = w.run(&op).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(bal(&w), 1077);
    assert!(counter(&w, &m) >= signed, "the counter stayed behind signed ones: {}", counter(&w, &m));
    assert!(w.read(|s| s.spare.values().all(|x| x.iter().all(|c| *c >= signed))), "a signed counter is in the pool");
}

/// #1: a refused request gives counters back only for outputs the mint says it never signed:
/// asked with /v1/restore, and nothing comes back when it can't be asked.
#[test]
fn counters_come_back_only_when_the_mint_says_unsigned() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 8);
    let c0 = counter(&w, &m);
    // The restore check fails: the forged token's operation is kept, nothing given back.
    m.s.lock().unwrap().fail_restore = 1;
    let op = w.receive(&forged(&m, 1, 1), USER, false, "receive", None, None).unwrap();
    assert!(w.run(&op).is_err());
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "dropped without knowing");
    assert_eq!(counter(&w, &m), c0 + 1);
    // Asked again: the mint says unsigned, so the token goes and its counter comes back.
    assert!(w.run(&op).unwrap_err().contains("nothing was received"));
    assert!(w.read(|s| s.ops.is_empty()));
    assert_eq!(counter(&w, &m), c0);
}

/// #2: given-back counters are used first, lowest first.
#[test]
fn given_back_counters_are_used_lowest_first() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let a = w.outputs(m.id, &[1, 1], false).unwrap();
    let _held = w.outputs(m.id, &[1, 1, 1], false).unwrap();
    w.change(|s| {
        Wallet::give_back(s, &a);
        Ok(())
    })
    .unwrap();
    assert_eq!(counter(&w, &m), 5);
    let n = w.outputs(m.id, &[1, 1, 1], false).unwrap();
    let got: Vec<u32> = n.iter().map(|o| o.counter.unwrap()).collect();
    assert_eq!(got, vec![0, 1, 5]);
    assert!(w.read(|s| s.spare.is_empty()));
}

/// #2: counters at stake per keyset stay below what a restore looks past; apps get a part.
#[test]
fn counters_at_stake_are_capped_below_the_restore_gap() {
    assert!(MAX_UNSETTLED < (RESTORE_BATCH * RESTORE_GAP_BATCHES) as usize);
    assert!(MAX_UNSETTLED_APPS + 64 + SPLIT_MOST + 7 + 64 <= MAX_UNSETTLED, "the user's largest send must fit");
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let k = m.id;
    // Apps: up to MAX_UNSETTLED_APPS in operations under way, then busy.
    w.change(|s| {
        let o = Wallet::make_outputs(s, k, &vec![1; MAX_UNSETTLED_APPS], false, "app")?;
        s.ops.push(Op { id: "a".into(), mint: URL.into(), unit: "sat".into(), amount: 0, outputs: o, kind: OpKind::Swap { inputs: vec![], purpose: "receive".into(), settles: None }, app: "app".into(), grant: None, created_at: 0, error: None });
        Ok(())
    })
    .unwrap();
    assert_eq!(w.change(|s| Wallet::make_outputs(s, k, &[1], false, "app")).unwrap_err(), BUSY_COUNTERS);
    // The user still has room for its largest operation, then is busy too.
    let user = w.change(|s| {
        let o = Wallet::make_outputs(s, k, &vec![1; MAX_UNSETTLED - MAX_UNSETTLED_APPS], false, USER)?;
        s.ops.push(Op { id: "u".into(), mint: URL.into(), unit: "sat".into(), amount: 0, outputs: o, kind: OpKind::Swap { inputs: vec![], purpose: "receive".into(), settles: None }, app: USER.into(), grant: None, created_at: 0, error: None });
        Ok(())
    });
    assert!(user.is_ok(), "{user:?}");
    assert_eq!(w.change(|s| Wallet::make_outputs(s, k, &[1], false, USER)).unwrap_err(), BUSY_COUNTERS);
}

/// #2 (probe p2): two apps hand in forged tokens at once and the user tops up; whatever got in,
/// a restore of the phrase finds every coin.
#[test]
fn concurrent_refusals_leave_no_gap_a_restore_cannot_cross() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 100);
    // Forged tokens that make 24 outputs each (amount 2^24 - 1).
    let big = |i: usize| {
        let ps: Vec<Proof> = (0..24).map(|b| serde_json::from_value(json!({ "amount": 1u64 << b, "id": m.id, "secret": format!("f{i}-{b}"), "C": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" })).unwrap()).collect();
        encode(URL, "sat", &ps).unwrap()
    };
    let mut ops = vec![];
    let mut busy = 0;
    for i in 0..10 {
        let app = if i < 5 { "app1" } else { "app2" };
        match w.receive(&big(i), app, false, "receive", None, None) {
            Ok(op) => ops.push(op),
            Err(e) => {
                assert!(e.starts_with("busy"), "{e}");
                busy += 1;
            }
        }
    }
    let k = m.id.to_string();
    assert!(w.read(|s| Wallet::unsettled(s, &k)) <= MAX_UNSETTLED_APPS);
    mint(&w, &m, 64);
    for op in &ops {
        assert!(w.run(op).is_err());
    }
    assert!(busy > 0 || ops.len() * 24 <= MAX_UNSETTLED_APPS);
    assert_eq!(bal(&w), 164);
    let r = wallet(&d, "r.json", &m);
    let out = r.restore_from_phrase(&words(&w), &[URL.into()], false).unwrap();
    assert_eq!(bal(&r), 164, "{out}");
}

/// #2: an app's tokens under way count against its refusal budget.
#[test]
fn an_apps_tokens_under_way_count_against_its_refusals() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    for i in 0..MAX_REFUSED {
        w.receive(&forged(&m, i, 8), "app", false, "receive", None, None).unwrap();
    }
    assert!(w.receive(&forged(&m, 99, 8), "app", false, "receive", None, None).unwrap_err().starts_with("busy"));
    // Another app, and the user, are not held up by it.
    w.receive(&forged(&m, 100, 8), "other", false, "receive", None, None).unwrap();
    w.receive(&forged(&m, 101, 8), USER, false, "receive", None, None).unwrap();
}

/// #3 (probe p5): a top-up whose invoice may have been paid keeps its mint; an unpaid one doesn't.
#[test]
fn a_mint_with_a_paid_top_up_is_not_removed() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 100, USER).unwrap();
    w.mint_invoice(&op).unwrap();
    let q = w.read(|s| match &s.ops[0].kind {
        OpKind::Mint { quote, .. } => quote.clone().unwrap(),
        _ => unreachable!(),
    });
    // Paid at the mint; the wallet hasn't claimed it yet.
    m.s.lock().unwrap().quotes.get_mut(&q).unwrap().1 = "PAID".into();
    assert!(w.remove_mint(URL, false).is_err());
    assert!(w.remove_mint(URL, true).is_err(), "forced");
    assert_eq!(w.read(|s| s.ops.len()), 1);
    // Unpaid: the mint may go.
    m.s.lock().unwrap().quotes.get_mut(&q).unwrap().1 = "UNPAID".into();
    w.remove_mint(URL, false).unwrap();
    assert!(w.read(|s| s.mints.is_empty() && s.ops.is_empty()));
}

/// #4: a lookup takes given-back counters the mint signed out of the pool.
#[test]
fn a_lookup_drops_signed_counters_from_the_pool() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 8);
    let c = counter(&w, &m);
    // A counter wrongly given back: the mint signed it.
    w.change(|s| {
        s.spare.entry(m.id.to_string()).or_default().insert(0);
        Ok(())
    })
    .unwrap();
    w.rescan_locked(URL).unwrap();
    assert!(w.read(|s| s.spare.get(&m.id.to_string()).is_none_or(|x| !x.contains(&0))));
    assert_eq!(counter(&w, &m), c);
}

/// #5: a lookup for a phrase the wallet no longer has writes nothing down.
#[test]
fn a_lookup_for_a_replaced_phrase_writes_nothing() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 64);
    let w = wallet(&d, "w.json", &m);
    let old = a.read(|s| s.seed.as_ref().unwrap().bytes().unwrap());
    let before = w.read(|s| (s.counters.clone(), s.scanned.clone(), s.scan_floor.clone()));
    assert_eq!(w.restore_mint(URL, &old).unwrap_err(), PHRASE_CHANGED);
    assert_eq!(w.read(|s| (s.counters.clone(), s.scanned.clone(), s.scan_floor.clone())), before);
    assert_eq!(bal(&w), 0);
}

/// #6: an operation that can't be written down reserves no counters.
#[test]
fn a_refused_operation_reserves_no_counters() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    let c = counter(&w, &m);
    let gone: Proof = serde_json::from_value(json!({ "amount": 8, "id": m.id, "secret": "not-in-the-wallet", "C": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" })).unwrap();
    let op = Op { id: random_id(), mint: URL.into(), unit: "sat".into(), amount: 8, outputs: vec![], kind: OpKind::Swap { inputs: vec![gone.clone()], purpose: "send".into(), settles: None }, app: USER.into(), grant: None, created_at: 0, error: None };
    let id = m.id;
    assert!(w.add_op_with(op, &[gone], |s| Wallet::make_outputs(s, id, &[8], false, USER)).is_err());
    assert_eq!(counter(&w, &m), c);
}
