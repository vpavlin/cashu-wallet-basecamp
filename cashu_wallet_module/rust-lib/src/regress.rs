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
    /// checkstate answers PENDING for every coin not spent
    all_pending: bool,
    /// melt: the invoice's amount, the state answered, a preimage given after the melt call,
    /// whether the melt takes the coins, whether it was called
    melt_amount: u64,
    /// The fee reserve a melt quote asks for (blank outputs for the change).
    melt_reserve: u64,
    melt_state: String,
    melt_preimage: Option<String>,
    melt_take: bool,
    melted: bool,
    /// a refusal (detail, code) for the melt quote's state, and for the melt itself
    melt_quote_err: Option<(String, u64)>,
    melt_err: Option<(String, u64)>,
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
            ("GET", "/v1/info") => okj(json!({ "name": "mock", "nuts": { "7": { "supported": true }, "9": { "supported": true }, "12": { "supported": true } } })),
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
            ("POST", "/v1/melt/quote/bolt11") => okj(json!({ "quote": "mq1", "amount": s.melt_amount, "fee_reserve": s.melt_reserve, "state": "UNPAID", "expiry": null, "request": b["request"] })),
            ("GET", "/v1/melt/quote/bolt11/mq1") if s.melt_quote_err.is_some() => {
                let (d, c) = s.melt_quote_err.clone().unwrap();
                bad(&d, c)
            }
            ("POST", "/v1/melt/bolt11") if s.melt_err.is_some() => {
                let (d, c) = s.melt_err.clone().unwrap();
                bad(&d, c)
            }
            ("GET", "/v1/melt/quote/bolt11/mq1") => {
                let pre = if s.melted { s.melt_preimage.clone() } else { None };
                okj(json!({ "quote": "mq1", "amount": s.melt_amount, "fee_reserve": 0, "state": s.melt_state, "payment_preimage": pre }))
            }
            ("POST", "/v1/melt/bolt11") => {
                s.melted = true;
                if s.melt_take {
                    let ins: Vec<Proof> = serde_json::from_value(b["inputs"].clone()).unwrap();
                    for p in &ins {
                        s.spent.insert(p.y().unwrap().to_hex());
                    }
                }
                okj(json!({ "quote": "mq1", "state": s.melt_state, "payment_preimage": s.melt_preimage, "change": [] }))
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
                        json!({ "Y": y, "state": if sp { "SPENT" } else if s.all_pending { "PENDING" } else { "UNSPENT" }, "witness": null })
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
    // Batch by batch (round 5, #1): the first batch's signatures are written down before its
    // coins are asked about, so the counter is past it.
    assert!(counter(&b, &m) >= RESTORE_BATCH, "counter {}", counter(&b, &m));
    assert!(b.read(|s| s.scan_pos.get(URL).is_some_and(|p| p.keysets.values().any(|k| k.signed_to > 0))));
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
fn outputs_the_mint_already_signed_mark_the_mint_until_skip_ahead() {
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
    // Decision 4: the mint had signed our fresh outputs, so the phrase is in use elsewhere. The
    // wallet stops, says so, and keeps the paid quote; no automatic lookup.
    m.s.lock().unwrap().auto_pay = true;
    let (op, _) = b.prepare_mint(URL, "bolt11", "sat", 32, USER).unwrap();
    let e = b.run(&op).unwrap_err();
    assert!(e.contains(ELSEWHERE_NOTICE), "{e}");
    assert!(b.read(|s| s.mints[URL].elsewhere && s.ops.iter().any(|o| o.id == op)));
    assert_eq!(b.overview()["mints"][0]["elsewhere"], true);
    assert_eq!(b.overview()["mints"][0]["canSkip"], true);
    b.skip_ahead(URL).unwrap();
    assert!(b.read(|s| !s.mints[URL].elsewhere));
    let r = b.run(&op).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(bal(&b), 32);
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
    w.add_op_with(op, &[], |_| Ok(vec![])).unwrap();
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
    // Decision 4: the token stays, the mint is marked; after Skip ahead it is received.
    assert!(w.run(&op).unwrap_err().contains(ELSEWHERE_NOTICE));
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)));
    w.skip_ahead(URL).unwrap();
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
    assert!(MAX_UNSETTLED_APPS + 30 + SPLIT_MOST + 7 + 40 <= MAX_UNSETTLED, "the user's largest send must fit");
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
    // Unpaid but not over yet: it may still be paid, so the mint stays (0.2.7 audit, H2).
    m.s.lock().unwrap().quotes.get_mut(&q).unwrap().1 = "UNPAID".into();
    assert!(w.remove_mint(URL, false).is_err());
    // Unpaid and over: the mint may go.
    w.change(|s| {
        if let OpKind::Mint { expiry, due, .. } = &mut s.ops[0].kind {
            *expiry = Some(1);
            *due = Some(1);
        }
        Ok(())
    })
    .unwrap();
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

// ---- round 4 (review of 0.2.3) ----
mod round4 {
    use super::*;
    use std::sync::atomic::AtomicBool;

    const EVIL: &str = "https://evil.test";

    /// The mock behind a wrapper that can rotate its keyset (a second mock's keys become the
    /// active keyset, the first's inactive: outputs on it are refused with 12002, coins of it are
    /// still taken), refuse every output as inactive, lose a swap's answer while the request is
    /// still on its way, answer 500 or a given refusal to swaps, run a hook after a quote, serve
    /// the same keysets under another URL, and answer quotes without a state.
    struct Rot {
        m: Arc<Mock>,
        n: Arc<Mock>,
        rotated: AtomicBool,
        inactive_always: AtomicBool,
        stash_swap: AtomicBool,
        stashed: Mutex<Option<Vec<u8>>>,
        fail500_swap: AtomicBool,
        refuse_swap: Mutex<Option<(String, u64)>>,
        hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
        stateless_quotes: AtomicBool,
    }
    impl Rot {
        fn new(m: &Arc<Mock>) -> Arc<Rot> {
            Arc::new(Rot {
                m: m.clone(),
                n: Mock::new(),
                rotated: false.into(),
                inactive_always: false.into(),
                stash_swap: false.into(),
                stashed: Mutex::new(None),
                fail500_swap: false.into(),
                refuse_swap: Mutex::new(None),
                hook: Mutex::new(None),
                stateless_quotes: false.into(),
            })
        }
        fn key_of(&self, id: &Id) -> Option<&Mock> {
            if *id == self.m.id {
                Some(&self.m)
            } else if *id == self.n.id {
                Some(&self.n)
            } else {
                None
            }
        }
        fn rotated_call(&self, method: &str, path: &str, b: &Value) -> Option<Result<(u16, Vec<u8>), String>> {
            let (m, n) = (&self.m, &self.n);
            Some(match (method, path) {
                ("GET", "/v1/keysets") => okj(json!({ "keysets": [
                    { "id": m.id, "unit": "sat", "active": false, "input_fee_ppk": 0 },
                    { "id": n.id, "unit": "sat", "active": true, "input_fee_ppk": 0 } ] })),
                ("GET", p) if p == format!("/v1/keys/{}", n.id) => okj(json!({ "keysets": [{ "id": n.id, "unit": "sat", "keys": n.keys }] })),
                ("POST", "/v1/swap") => {
                    let ins: Vec<Proof> = serde_json::from_value(b["inputs"].clone()).unwrap();
                    let outs: Vec<BlindedMessage> = serde_json::from_value(b["outputs"].clone()).unwrap();
                    if outs.iter().any(|o| o.keyset_id == m.id) {
                        return Some(bad("Inactive Keyset", 12002));
                    }
                    let mut ms = m.s.lock().unwrap();
                    let mut ns = n.s.lock().unwrap();
                    for p in &ins {
                        let Some(k) = self.key_of(&p.keyset_id).and_then(|x| x.ks.get(&u64::from(p.amount))) else { return Some(bad("Token not verified", 10003)) };
                        if verify_message(k, p.c, &p.secret.to_bytes()).is_err() {
                            return Some(bad("Token not verified", 10003));
                        }
                        if ms.spent.contains(&p.y().unwrap().to_hex()) {
                            return Some(bad("Token already spent", 11001));
                        }
                    }
                    if outs.iter().any(|o| ms.signed.contains_key(&o.blinded_secret.to_hex()) || ns.signed.contains_key(&o.blinded_secret.to_hex())) {
                        return Some(bad("Duplicate outputs", 11008));
                    }
                    if sum(&ins) != outs.iter().map(|o| u64::from(o.amount)).sum::<u64>() {
                        return Some(bad("Transaction unbalanced", 11002));
                    }
                    for p in &ins {
                        ms.spent.insert(p.y().unwrap().to_hex());
                    }
                    let sigs = n.sign(&mut ns, &outs).unwrap();
                    okj(json!({ "signatures": sigs }))
                }
                ("POST", "/v1/mint/bolt11") => {
                    let q = b["quote"].as_str().unwrap().to_string();
                    let outs: Vec<BlindedMessage> = serde_json::from_value(b["outputs"].clone()).unwrap();
                    if outs.iter().any(|o| o.keyset_id == m.id) {
                        return Some(bad("Inactive Keyset", 12002));
                    }
                    let mut ms = m.s.lock().unwrap();
                    let mut ns = n.s.lock().unwrap();
                    if ms.quotes[&q].1 != "PAID" {
                        return Some(bad("Quote not paid", 20001));
                    }
                    if outs.iter().any(|o| ms.signed.contains_key(&o.blinded_secret.to_hex()) || ns.signed.contains_key(&o.blinded_secret.to_hex())) {
                        return Some(bad("Invoice already paid or pending", 20006));
                    }
                    let sigs = n.sign(&mut ns, &outs).unwrap();
                    ms.quotes.get_mut(&q).unwrap().1 = "ISSUED".into();
                    okj(json!({ "signatures": sigs }))
                }
                ("POST", "/v1/restore") => {
                    let outs: Vec<BlindedMessage> = serde_json::from_value(b["outputs"].clone()).unwrap();
                    let ms = m.s.lock().unwrap();
                    let ns = n.s.lock().unwrap();
                    let (mut o2, mut sg) = (vec![], vec![]);
                    for o in outs {
                        if let Some(sig) = ms.signed.get(&o.blinded_secret.to_hex()).or(ns.signed.get(&o.blinded_secret.to_hex())) {
                            o2.push(o.clone());
                            sg.push(sig.clone());
                        }
                    }
                    okj(json!({ "outputs": o2, "signatures": sg }))
                }
                _ => return None,
            })
        }
    }
    impl Http for Rot {
        fn send(&self, method: &str, url: &str, body: Option<&[u8]>, i: &str) -> Result<(u16, Vec<u8>), String> {
            if let Some(p) = url.strip_prefix(EVIL) {
                return self.send(method, &format!("{URL}{p}"), body, i);
            }
            let path = url.strip_prefix(URL).unwrap().to_string();
            let b: Value = body.map(|b| serde_json::from_slice(b).unwrap()).unwrap_or(Value::Null);
            if method == "POST" && path == "/v1/swap" {
                if self.stash_swap.swap(false, Ordering::SeqCst) {
                    *self.stashed.lock().unwrap() = body.map(|b| b.to_vec());
                    return Err("Tor: no answer in time".into());
                }
                if self.fail500_swap.load(Ordering::SeqCst) {
                    return Ok((500, b"internal error".to_vec()));
                }
                if let Some((d, code)) = self.refuse_swap.lock().unwrap().clone() {
                    return bad(&d, code);
                }
            }
            if self.inactive_always.load(Ordering::SeqCst) && method == "POST" && (path == "/v1/swap" || path == "/v1/mint/bolt11") {
                return bad("Inactive Keyset", 12002);
            }
            if self.stateless_quotes.load(Ordering::SeqCst) && method == "GET" && path.starts_with("/v1/mint/quote/bolt11/") {
                let q = path.rsplit('/').next().unwrap();
                return okj(json!({ "quote": q, "amount_paid": 0, "amount_issued": 0 }));
            }
            if self.rotated.load(Ordering::SeqCst) {
                if let Some(r) = self.rotated_call(method, &path, &b) {
                    return r;
                }
            }
            let r = self.m.send(method, url, body, i);
            if method == "POST" && path == "/v1/mint/quote/bolt11" {
                if let Some(h) = self.hook.lock().unwrap().take() {
                    h();
                }
            }
            r
        }
    }

    fn on(d: &tempfile::TempDir, name: &str, h: &Arc<Rot>) -> Wallet {
        let w = Wallet::open(d.path().join(name), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
        w.add_mint(URL, Route::Tor).unwrap();
        w
    }
    /// A token worth `amount` from another wallet of the plain mock.
    fn token(d: &tempfile::TempDir, m: &Arc<Mock>, name: &str, amount: u64) -> String {
        let a = wallet(d, name, m);
        mint(&a, m, amount);
        a.send(URL, "sat", amount).unwrap()["token"].as_str().unwrap().to_string()
    }
    /// A wallet on `h` whose only coin is one `amount` coin (an app's receive is binary), so a
    /// send of less needs a swap.
    fn one_coin(d: &tempfile::TempDir, m: &Arc<Mock>, h: &Arc<Rot>, name: &str, amount: u64) -> Wallet {
        let t = token(d, m, &format!("src-{name}"), amount);
        let b = on(d, name, h);
        let op = b.receive(&t, "some_app", false, "receive", None, None).unwrap();
        b.run(&op).unwrap();
        assert_eq!(b.read(|s| s.mints[URL].proofs.len()), 1);
        b
    }
    fn unspent(m: &Arc<Mock>, t: &str) -> bool {
        let ps = Token::from_str(t).unwrap().proofs(&[serde_json::from_value(json!({ "id": m.id, "unit": "sat", "active": true, "input_fee_ppk": 0 })).unwrap()]).unwrap();
        ps.iter().all(|p| !m.s.lock().unwrap().spent.contains(&p.y().unwrap().to_hex()))
    }

    /// #1 (probe F1): a token written down before the mint rotated its keyset is received on the
    /// new keyset, by the user and by an app; never dropped.
    #[test]
    fn a_rotation_doesnt_drop_a_token() {
        for who in [USER, "some_app"] {
            let d = tempfile::tempdir().unwrap();
            let m = Mock::new();
            let h = Rot::new(&m);
            let t = token(&d, &m, "a.json", 64);
            let b = on(&d, "b.json", &h);
            let op = b.receive(&t, who, false, "receive", None, None).unwrap();
            h.rotated.store(true, Ordering::SeqCst);
            let r = b.run(&op).unwrap();
            assert_eq!(r["state"], "done", "{who}: {r}");
            assert_eq!(bal(&b), 64, "{who}");
            assert!(b.read(|s| s.mints[URL].proofs.iter().all(|p| p.keyset_id == h.n.id)));
            // The refused outputs' counters on the old keyset came back (the mint said unsigned).
            assert_eq!(b.read(|s| Wallet::unsettled(s, &m.id.to_string())), 0);
        }
    }

    /// #1: a refusal about the outputs that fresh keysets don't cure keeps the token, whose
    /// coins stay unspent, and it goes through once the mint takes the outputs.
    #[test]
    fn a_stubborn_output_refusal_keeps_the_token() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let t = token(&d, &m, "a.json", 64);
        let b = on(&d, "b.json", &h);
        let op = b.receive(&t, "some_app", false, "receive", None, None).unwrap();
        h.inactive_always.store(true, Ordering::SeqCst);
        assert!(b.run(&op).is_err());
        assert!(b.read(|s| s.ops.iter().any(|o| o.id == op)), "the token was dropped");
        assert!(unspent(&m, &t));
        h.inactive_always.store(false, Ordering::SeqCst);
        assert_eq!(b.run(&op).unwrap()["state"], "done");
        assert_eq!(bal(&b), 64);
    }

    /// #1 (probe F1b): a paid top-up whose outputs were made on the keyset the mint then rotated
    /// out is minted on the new one.
    #[test]
    fn a_paid_top_up_mints_past_a_rotation() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let b = on(&d, "b.json", &h);
        m.s.lock().unwrap().auto_pay = true;
        let (op, _) = b.prepare_mint(URL, "bolt11", "sat", 100, USER).unwrap();
        b.mint_invoice(&op).unwrap();
        // Outputs made before the rotation (as a run cut short after making them would leave).
        b.change(|s| {
            let outs = Wallet::make_outputs(s, m.id, &split(100), false, USER)?;
            s.ops.iter_mut().find(|o| o.id == op).unwrap().outputs = outs;
            Ok(())
        })
        .unwrap();
        h.rotated.store(true, Ordering::SeqCst);
        let r = b.run(&op).unwrap();
        assert_eq!(r["state"], "done", "{r}");
        assert_eq!(bal(&b), 100);
        assert_eq!(m.s.lock().unwrap().quotes.values().filter(|(_, st)| st == "PAID").count(), 0);
    }

    /// #1: sends and top-ups right after a rotation (the wallet's keysets still say the old one
    /// is active) go through on the new keyset.
    #[test]
    fn coins_are_made_on_the_new_keyset_after_a_rotation() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let b = on(&d, "b.json", &h);
        m.s.lock().unwrap().auto_pay = true;
        let (op, _) = b.prepare_mint(URL, "bolt11", "sat", 64, USER).unwrap();
        b.run(&op).unwrap();
        h.rotated.store(true, Ordering::SeqCst);
        let v = b.send(URL, "sat", 10).unwrap();
        assert!(v["token"].is_string(), "{v}");
        assert_eq!(bal(&b), 54);
        let (op, _) = b.prepare_mint(URL, "bolt11", "sat", 32, USER).unwrap();
        assert_eq!(b.run(&op).unwrap()["state"], "done");
        assert_eq!(bal(&b), 86);
    }

    /// #2 (probe F2): a send whose swap answer is lost while the request is still on its way is
    /// kept, not dropped with its coins back; once the request lands, running it again finishes
    /// it with the token.
    #[test]
    fn a_send_whose_answer_is_lost_is_kept_and_finished() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let b = one_coin(&d, &m, &h, "b.json", 64);
        h.stash_swap.store(true, Ordering::SeqCst);
        assert!(b.send(URL, "sat", 10).is_err());
        let op = b.read(|s| s.ops.first().map(|o| o.id.clone())).expect("the send was dropped");
        assert_eq!(bal(&b), 0, "the coins came back while the request may land");
        // The request lands at the mint.
        let body = h.stashed.lock().unwrap().take().unwrap();
        let (st, _) = m.send("POST", &format!("{URL}/v1/swap"), Some(&body), "x").unwrap();
        assert_eq!(st, 200);
        assert!(b.send(URL, "sat", 5).is_err(), "nothing is left to send");
        let v = b.run(&op).unwrap();
        assert!(v["token"].is_string(), "{v}");
        assert_eq!(bal(&b), 54);
        assert_eq!(b.read(|s| s.mints[URL].pending.len()), 1);
    }

    /// #3 (probe F3): swaps answered with 500 leave no counters behind uncounted: the send is
    /// kept, and a restore afterwards finds every coin.
    #[test]
    fn failed_sends_leave_no_gap_a_restore_cannot_cross() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let b = one_coin(&d, &m, &h, "b.json", 1024);
        h.fail500_swap.store(true, Ordering::SeqCst);
        for _ in 0..11 {
            assert!(b.send(URL, "sat", 1).is_err());
        }
        let k = m.id.to_string();
        assert!(b.read(|s| Wallet::unsettled(s, &k)) < (RESTORE_BATCH * RESTORE_GAP_BATCHES) as usize);
        assert_eq!(b.read(|s| s.ops.len()), 1, "one send holds the coin; the others had nothing to send");
        h.fail500_swap.store(false, Ordering::SeqCst);
        let send = b.read(|s| s.ops[0].id.clone());
        assert!(b.run(&send).unwrap()["token"].is_string());
        let (op, _) = b.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
        b.run(&op).unwrap();
        let c = wallet(&d, "c.json", &m);
        c.restore_from_phrase(&words(&b), &[URL.to_string()], false).unwrap();
        // Everything B holds, and the 1 sat token nobody redeemed yet.
        assert_eq!(bal(&c), bal(&b) + 1);
    }

    /// #3: outputs let go of when the mint can't be asked about them count as at stake, and the
    /// next operation there asks the mint and frees them.
    #[test]
    fn lost_counters_are_counted_then_settled() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let b = one_coin(&d, &m, &h, "b.json", 64);
        let k = m.id.to_string();
        let before = counter(&b, &m);
        *h.refuse_swap.lock().unwrap() = Some(("Transaction unbalanced".into(), 11002));
        m.s.lock().unwrap().fail_restore = 1;
        let e = b.send(URL, "sat", 10).unwrap_err();
        assert!(e.contains("back in the wallet"), "{e}");
        assert_eq!(bal(&b), 64);
        let lost = b.read(|s| s.lost.get(&k).map_or(0, |l| l.len()));
        assert!(lost > 0);
        assert_eq!(b.read(|s| Wallet::unsettled(s, &k)), lost);
        *h.refuse_swap.lock().unwrap() = None;
        // The next send asks the mint first: the lost counters are free again and reused.
        assert!(b.send(URL, "sat", 10).unwrap()["token"].is_string());
        assert!(b.read(|s| s.lost.is_empty()));
        assert!(counter(&b, &m) <= before + lost as u32 + 1, "counter {} before {before}", counter(&b, &m));
    }

    /// #4 (probe F4): an invoice is never handed out for an operation that went while its quote
    /// was asked for.
    #[test]
    fn no_invoice_for_an_operation_gone_meanwhile() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let w = Arc::new(on(&d, "w.json", &h));
        let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 500, USER).unwrap();
        let weak = Arc::downgrade(&w);
        let id = op.clone();
        *h.hook.lock().unwrap() = Some(Box::new(move || {
            weak.upgrade().unwrap().change(|s| {
                s.ops.retain(|o| o.id != id);
                Ok(())
            })
            .unwrap();
        }));
        assert_eq!(w.mint_invoice(&op).unwrap_err(), ALREADY_DONE);
    }

    /// #4: removing a mint waits for the operation running there.
    #[test]
    fn removing_a_mint_waits_for_its_lock() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let w = Arc::new(on(&d, "w.json", &h));
        let lock = w.mint_lock(URL);
        let g = lock.lock().unwrap();
        let w2 = w.clone();
        let t = std::thread::spawn(move || w2.remove_mint(URL, false));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(w.read(|s| s.mints.contains_key(URL)), "removed while an operation held the mint");
        drop(g);
        t.join().unwrap().unwrap();
        assert!(w.read(|s| !s.mints.contains_key(URL)));
    }

    /// #5 (probe F5): the same keysets under another URL are refused, and the first mint keeps
    /// working.
    #[test]
    fn the_same_keysets_under_another_url_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let a = on(&d, "a.json", &h);
        mint(&a, &m, 100);
        let b = Wallet::open(d.path().join("b.json"), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
        b.restore_from_phrase(&words(&a), &[URL.to_string()], false).unwrap();
        let e = b.add_mint(EVIL, Route::Tor).unwrap_err();
        assert!(e.contains("same keysets"), "{e}");
        let r = b.restore_from_phrase(&words(&a), &[EVIL.to_string()], true).unwrap();
        assert_eq!(r["mints"][0]["ok"], false, "{r}");
        assert!(b.send(URL, "sat", 37).unwrap()["token"].is_string());
        let (op, _) = b.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
        assert_eq!(b.run(&op).unwrap()["state"], "done");
    }

    /// #6 (probe F6): a token an app spent and settled isn't taken back by a restore while its
    /// coins are unspent; once the recipient redeemed it, the wallet forgets it.
    #[test]
    fn a_settled_token_is_not_restored_and_is_forgotten_once_redeemed() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = wallet(&d, "w.json", &m);
        mint(&w, &m, 100);
        let g = w.request_grant("app", URL, "sat", 50, "day", "x").unwrap();
        w.decide_grant(&g.id, GrantState::Active).unwrap();
        let t = w.spend("app", &g.id, 20).unwrap()["token"].as_str().unwrap().to_string();
        w.settle("app", &t, "").unwrap();
        let before = bal(&w);
        w.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
        assert_eq!(bal(&w), before, "the settled token was taken back");
        assert!(w.read(|s| !s.mints[URL].gone.is_empty()));
        // The recipient redeems it; the next lookup forgets it.
        let r = wallet(&d, "r.json", &m);
        let op = r.receive(&t, USER, false, "receive", None, None).unwrap();
        r.run(&op).unwrap();
        w.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
        assert_eq!(bal(&w), before);
        assert!(w.read(|s| s.mints[URL].gone.is_empty()));
    }

    /// #7: an app may have only a few unpaid top-ups open; quotes expired unpaid go; waiting for a
    /// payment doesn't hold the mint's lock.
    #[test]
    fn open_quotes_are_bounded_and_expire() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = Arc::new(wallet(&d, "w.json", &m));
        for _ in 0..MAX_APP_QUOTES {
            w.prepare_mint(URL, "bolt11", "sat", 10, "app").unwrap();
        }
        assert!(w.prepare_mint(URL, "bolt11", "sat", 10, "app").unwrap_err().starts_with("busy"));
        w.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
        // Two invoices asked for, both expired long ago; one of them was paid.
        let (unpaid, _) = w.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
        w.mint_invoice(&unpaid).unwrap();
        m.s.lock().unwrap().auto_pay = true;
        let (paid, _) = w.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
        w.mint_invoice(&paid).unwrap();
        m.s.lock().unwrap().auto_pay = false;
        w.change(|s| {
            for o in s.ops.iter_mut().filter(|o| o.id == unpaid || o.id == paid) {
                if let OpKind::Mint { expiry, due, .. } = &mut o.kind {
                    *expiry = Some(1);
                    *due = Some(1);
                }
            }
            Ok(())
        })
        .unwrap();
        w.expire_quotes();
        assert!(w.read(|s| !s.ops.iter().any(|o| o.id == unpaid)));
        assert!(w.read(|s| s.ops.iter().any(|o| o.id == paid)));
        // A run waiting for a payment leaves the mint's lock free.
        let (waits, _) = w.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
        let w2 = w.clone();
        let t = std::thread::spawn(move || w2.run(&waits));
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert!(w.mint_lock(URL).try_lock().is_ok(), "the run holds the mint's lock while it waits");
        assert_eq!(t.join().unwrap().unwrap()["state"], "unpaid");
    }

    /// #8 / round 6 #1: an invoice of a method that shows no state and nothing paid yet may
    /// still be paid: it keeps its mint unless the user forces the mint out.
    #[test]
    fn a_stateless_unpaid_quote_goes_only_when_forced() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let w = on(&d, "w.json", &h);
        let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
        w.mint_invoice(&op).unwrap();
        h.stateless_quotes.store(true, Ordering::SeqCst);
        assert!(w.remove_mint(URL, false).is_err());
        // Not over yet: kept even forced (0.2.7 audit, H2).
        assert!(w.remove_mint(URL, true).is_err());
        w.change(|s| {
            if let OpKind::Mint { quote_at, .. } = &mut s.ops[0].kind {
                *quote_at = Some(0);
            }
            Ok(())
        })
        .unwrap();
        assert!(w.remove_mint(URL, false).is_err());
        w.remove_mint(URL, true).unwrap();
        assert!(w.read(|s| s.mints.is_empty() && s.ops.is_empty()));
    }

    /// #9: a phrase switched away from and back to doesn't reuse the counters of its own
    /// operations still under way.
    #[test]
    fn switching_phrases_back_keeps_clear_of_pending_outputs() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = wallet(&d, "w.json", &m);
        mint(&w, &m, 64);
        let a_words = words(&w);
        let t = token(&d, &m, "src.json", 32);
        // Written down, not run: its outputs hold counters of phrase A.
        let op = w.receive(&t, USER, false, "receive", None, None).unwrap();
        let held: BTreeSet<String> = w.read(|s| s.ops[0].outputs.iter().map(|o| o.b.clone()).collect());
        let other = wallet(&d, "o.json", &m);
        w.restore_from_phrase(&words(&other), &[URL.to_string()], true).unwrap();
        w.restore_from_phrase(&a_words, &[URL.to_string()], true).unwrap();
        let max_held = w.read(|s| s.ops[0].outputs.iter().filter_map(|o| o.counter).max().unwrap());
        assert!(counter(&w, &m) > max_held, "counter {} held up to {max_held}", counter(&w, &m));
        mint(&w, &m, 16);
        let made: BTreeSet<String> = w.read(|s| s.ops.iter().flat_map(|o| o.outputs.iter().map(|x| x.b.clone())).collect());
        assert!(made.is_superset(&held));
        assert_eq!(w.run(&op).unwrap()["state"], "done");
    }

    /// #11: a send whose coins were spent elsewhere is an error, never "done" without a token.
    #[test]
    fn a_send_of_coins_spent_elsewhere_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = Rot::new(&m);
        let w = one_coin(&d, &m, &h, "w.json", 64);
        {
            let ys: Vec<String> = w.read(|s| s.mints[URL].proofs.iter().map(|p| p.y().unwrap().to_hex()).collect());
            m.s.lock().unwrap().spent.extend(ys);
        }
        let e = w.send(URL, "sat", 10).unwrap_err();
        assert!(e.contains("spent elsewhere"), "{e}");
    }
}

/// The fifth review round (wallet 0.2.4): each probe of the reviewer, now asserting the right
/// behaviour.
mod round5 {
    use super::*;
    use std::sync::atomic::AtomicBool;

    const USER_MINT: &str = "https://evil.test";

    /// The plain mock, plus: swaps refused definitively, /v1/restore missing (404) or failing
    /// (500), mint quotes in the older `paid: bool` format, and a second URL serving the same
    /// mint (`USER_MINT`).
    struct W {
        m: Arc<Mock>,
        refuse_swap: AtomicBool,
        no_restore: AtomicBool,
        restore500: AtomicBool,
        legacy_quotes: AtomicBool,
        /// The mint's info says it doesn't serve NUT-09.
        no_info9: AtomicBool,
    }
    impl Http for W {
        fn send(&self, method: &str, url: &str, body: Option<&[u8]>, i: &str) -> Result<(u16, Vec<u8>), String> {
            if let Some(p) = url.strip_prefix(USER_MINT) {
                return self.send(method, &format!("{URL}{p}"), body, i);
            }
            let path = url.strip_prefix(URL).unwrap().to_string();
            if method == "POST" && path == "/v1/swap" && self.refuse_swap.load(Ordering::SeqCst) {
                return bad("Transaction unbalanced", 11002);
            }
            if method == "POST" && path == "/v1/restore" && self.no_restore.load(Ordering::SeqCst) {
                return Ok((404, b"Not Found".to_vec()));
            }
            if method == "GET" && path == "/v1/info" && self.no_info9.load(Ordering::SeqCst) {
                return okj(json!({ "name": "mock", "nuts": { "9": { "supported": false } } }));
            }
            if method == "POST" && path == "/v1/restore" && self.restore500.load(Ordering::SeqCst) {
                return Ok((500, b"internal error".to_vec()));
            }
            if self.legacy_quotes.load(Ordering::SeqCst) {
                if method == "POST" && path == "/v1/mint/quote/bolt11" {
                    let (st, b) = self.m.send(method, url, body, i)?;
                    let mut v: Value = serde_json::from_slice(&b).unwrap();
                    v.as_object_mut().unwrap().remove("state");
                    v["paid"] = false.into();
                    // The mint's clock says it expired an hour ago (or this device's runs fast).
                    v["expiry"] = (now_ms() / 1000 - 3600).into();
                    return Ok((st, v.to_string().into_bytes()));
                }
                if method == "GET" && path.starts_with("/v1/mint/quote/bolt11/") {
                    let q = path.rsplit('/').next().unwrap();
                    let (a, st) = self.m.s.lock().unwrap().quotes[q].clone();
                    return okj(json!({ "quote": q, "amount": a, "request": "lnbcrt", "paid": st == "PAID" || st == "ISSUED", "expiry": now_ms() / 1000 - 3600 }));
                }
            }
            self.m.send(method, url, body, i)
        }
    }
    fn wrap(m: &Arc<Mock>) -> Arc<W> {
        Arc::new(W {
            m: m.clone(),
            refuse_swap: AtomicBool::new(false),
            no_restore: AtomicBool::new(false),
            restore500: AtomicBool::new(false),
            legacy_quotes: AtomicBool::new(false),
            no_info9: AtomicBool::new(false),
        })
    }
    fn on(d: &tempfile::TempDir, name: &str, h: &Arc<W>) -> Wallet {
        let w = Wallet::open(d.path().join(name), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
        w.add_mint(URL, Route::Tor).unwrap();
        w
    }
    /// What round 5's `need_lookup` did: a lookup due at the mint, from the counters as they are.
    fn floor_lookup(w: &Wallet, m: &Arc<Mock>) {
        let k = m.id.to_string();
        w.change(|s| {
            let c = s.counters.get(&k).copied().unwrap_or(0);
            s.scan_floor.entry(URL.to_string()).or_default().insert(k.clone(), c);
            Ok(())
        })
        .unwrap();
    }
    fn grant(w: &Wallet) -> String {
        let g = w.request_grant("app", URL, "sat", 50, "day", "x").unwrap();
        w.decide_grant(&g.id, GrantState::Active).unwrap();
        g.id
    }
    /// Signatures for counters `from..from + n` of the wallet's phrase, as if another device (or
    /// a long life) made them; all but `unspent` of them spent.
    fn sign_many(w: &Wallet, m: &Arc<Mock>, from: u32, n: u32, unspent: u32) {
        let seed = w.read(|s| s.seed.clone().unwrap().bytes().unwrap());
        let mut s = m.s.lock().unwrap();
        let k = &m.ks[&1];
        for c in from..from + n {
            let (secret, r) = derive(&seed, m.id, c).unwrap();
            let (b, _) = blind_message(&secret.to_bytes(), Some(r)).unwrap();
            let sig = BlindSignature::new(Amount::from(1u64), sign_message(k, &b).unwrap(), m.id, &b, k).unwrap();
            s.signed.insert(b.to_hex(), sig);
            if c >= from + unspent {
                s.spent.insert(cashu::dhke::hash_to_curve(secret.as_bytes()).unwrap().to_hex());
            }
        }
    }

    /// #3 (probe A): a token an app settled with change isn't credited back by a lookup.
    #[test]
    fn a_token_settled_with_change_is_not_restored() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = wallet(&d, "w.json", &m);
        mint(&w, &m, 100);
        let g = grant(&w);
        let t = w.spend("app", &g, 20).unwrap()["token"].as_str().unwrap().to_string();
        let payee = wallet(&d, "p.json", &m);
        mint(&payee, &m, 4);
        let change = payee.send(URL, "sat", 4).unwrap()["token"].as_str().unwrap().to_string();
        let op = w.settle("app", &t, &change).unwrap().unwrap();
        w.run(&op).unwrap();
        let before = bal(&w);
        assert_eq!(before, 84);
        w.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
        assert_eq!(bal(&w), before, "the payee's unredeemed token was credited back");
    }

    /// #3 (probe A2): settling with change that was spent already doesn't drop the token without
    /// a trace either.
    #[test]
    fn a_token_settled_with_spent_change_is_not_restored() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = wallet(&d, "w.json", &m);
        mint(&w, &m, 100);
        let g = grant(&w);
        let t = w.spend("app", &g, 20).unwrap()["token"].as_str().unwrap().to_string();
        let other = wallet(&d, "o.json", &m);
        mint(&other, &m, 4);
        let spent = other.send(URL, "sat", 4).unwrap()["token"].as_str().unwrap().to_string();
        let o2 = wallet(&d, "o2.json", &m);
        let op = o2.receive(&spent, USER, false, "receive", None, None).unwrap();
        o2.run(&op).unwrap();
        let op = w.settle("app", &t, &spent).unwrap().unwrap();
        let _ = w.run(&op);
        assert!(w.read(|s| s.mints[URL].pending.is_empty() && !s.mints[URL].gone.is_empty()));
        let before = bal(&w);
        w.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
        assert_eq!(bal(&w), before);
    }

    /// INVARIANTS decisions 5/6 (replaces round 5's "a mint without restore never wedges"): a
    /// mint whose info doesn't say it serves NUT-09 (or NUT-07, NUT-12) is refused up front, with
    /// the reason.
    #[test]
    fn a_mint_without_restore_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = wrap(&m);
        h.no_info9.store(true, Ordering::SeqCst);
        let w = Wallet::open(d.path().join("w.json"), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
        let e = w.add_mint(URL, Route::Tor).unwrap_err();
        assert!(e.contains("NUT-09") && e.contains("NUT-07") && e.contains("not adding it"), "{e}");
        assert!(w.read(|s| s.mints.is_empty()));
    }

    /// Round 6: one 404 to a restore request doesn't mark a mint as serving no NUT-09 for good
    /// (only its info does); the cause is shown, and the lost counters stay counted.
    #[test]
    fn a_404_alone_doesnt_mark_the_mint() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = wrap(&m);
        let w = on(&d, "w.json", &h);
        mint(&w, &m, 64);
        h.no_restore.store(true, Ordering::SeqCst);
        h.refuse_swap.store(true, Ordering::SeqCst);
        let _ = w.send(URL, "sat", 3);
        let _ = w.send(URL, "sat", 3);
        assert!(w.read(|s| s.lost.get(&m.id.to_string()).is_some_and(|l| !l.is_empty())));
        assert!(w.read(|s| s.mints[URL].notice.clone().unwrap_or_default().contains("Skip ahead")));
    }

    /// #2 / round 6 #3: lost counters count in full. Past the cap every new output there is
    /// "busy" with why; the user skips ahead once the mint answers again, and goes on.
    #[test]
    fn lost_counters_count_in_full_and_skip_ahead_clears_them() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = wrap(&m);
        let w = on(&d, "w.json", &h);
        mint(&w, &m, 64);
        let k = m.id.to_string();
        h.restore500.store(true, Ordering::SeqCst);
        w.change(|s| {
            let c = s.counters[&k];
            s.counters.insert(k.clone(), c + 450);
            s.lost.insert(k.clone(), (c..c + 450).collect());
            s.mints.get_mut(URL).unwrap().notice = Some("the mint's restore requests fail (500)".into());
            Ok(())
        })
        .unwrap();
        let id = Id::from_str(&k).unwrap();
        let e = w.change(|s| Wallet::make_outputs(s, id, &[1; 10], false, USER)).unwrap_err();
        assert!(e.starts_with("busy") && e.contains("restore requests fail") && e.contains("Skip ahead"), "{e}");
        assert_eq!(w.overview()["mints"][0]["canSkip"], true);
        // While the mint can't be asked, skipping changes nothing.
        assert!(w.skip_ahead(URL).is_err());
        assert!(w.read(|s| s.lost.contains_key(&k)));
        h.restore500.store(false, Ordering::SeqCst);
        w.skip_ahead(URL).unwrap();
        assert!(w.read(|s| !s.lost.contains_key(&k)));
        assert!(w.change(|s| Wallet::make_outputs(s, id, &[1; 10], false, USER)).is_ok());
    }

    /// #1 (probe C): a wallet whose phrase the mint signed more than 20 000 coins for (nearly all
    /// spent) is looked up all the same: the few unspent coins come back, here and on a fresh
    /// device, and the mint takes new outputs.
    #[test]
    fn a_long_lived_wallet_is_looked_up() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = wallet(&d, "w.json", &m);
        mint(&w, &m, 64);
        let base = counter(&w, &m);
        sign_many(&w, &m, base, 20_001, 10);
        w.change(|s| {
            s.counters.insert(m.id.to_string(), base + 20_001);
            Ok(())
        })
        .unwrap();
        let r = w.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
        assert_eq!(r["mints"][0]["ok"], true, "{r}");
        assert_eq!(bal(&w), 64 + 10);
        assert!(w.send(URL, "sat", 3).unwrap()["token"].is_string());
        let d2 = tempfile::tempdir().unwrap();
        let f = Wallet::open(d2.path().join("f.json"), m.clone(), m.clone(), Arc::new(|_: &str| {})).unwrap();
        let r = f.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
        assert_eq!(r["mints"][0]["ok"], true, "{r}");
        // The 3 sent are in a token nobody redeemed yet: unspent, so a fresh device takes them too.
        assert_eq!(bal(&f), 64 + 10);
    }

    /// #1: a lookup that needs more requests than one run allows goes on from where it stopped,
    /// keeping what it found, instead of starting again at counter 0.
    #[test]
    fn a_lookup_cut_short_resumes() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let a = wallet(&d, "a.json", &m);
        mint(&a, &m, 64);
        let base = counter(&a, &m);
        sign_many(&a, &m, base, 900, 900);
        let b = Wallet::open(d.path().join("b.json"), m.clone(), m.clone(), Arc::new(|_: &str| {})).unwrap();
        b.max_requests.store(4, Ordering::Relaxed);
        let r = b.restore_from_phrase(&words(&a), &[URL.to_string()], false).unwrap();
        assert_eq!(r["mints"][0]["ok"], false, "{r}");
        let first = b.read(|s| s.scan_pos[URL].keysets[&m.id.to_string()].from);
        assert_eq!(first, 4 * RESTORE_BATCH);
        let got = bal(&b);
        assert!(got > 0);
        let r = b.restore_from_phrase(&words(&a), &[URL.to_string()], true).unwrap();
        assert_eq!(r["mints"][0]["ok"], false, "{r}");
        assert_eq!(b.read(|s| s.scan_pos[URL].keysets[&m.id.to_string()].from), 8 * RESTORE_BATCH);
        // 14 requests in all (9 batches with coins, 5 empty): two more runs, then it is done.
        for n in 0..2 {
            let r = b.restore_from_phrase(&words(&a), &[URL.to_string()], true).unwrap();
            assert_eq!(r["mints"][0]["ok"], n == 1, "{r}");
        }
        assert!(b.read(|s| !s.scan_pos.contains_key(URL) && s.scanned.contains(URL)));
        assert_eq!(bal(&b), 64 + 900);
        // The counter is one past the last signed one, so new coins are within a restore's reach.
        assert_eq!(counter(&b, &m), base + 900);
    }

    /// Round 6, #2: a lookup that keeps failing (the mint's /v1/restore fails) blocks new outputs
    /// there, invoices included, and says so; a send of coins as they are goes through. Skip
    /// ahead needs the mint to answer (no jump without it any more: every mint serves NUT-09),
    /// then the mint takes new operations again.
    #[test]
    fn a_failing_lookup_blocks_until_skip_ahead() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = wrap(&m);
        let w = on(&d, "w.json", &h);
        mint(&w, &m, 64);
        let c0 = counter(&w, &m);
        floor_lookup(&w, &m);
        h.restore500.store(true, Ordering::SeqCst);
        // Coins handed over as they are need no outputs, so no lookup.
        let coin = w.read(|s| u64::from(s.mints[URL].proofs[0].amount));
        assert!(w.send(URL, "sat", coin).unwrap()["token"].is_string());
        for _ in 0..4 {
            let e = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap_err();
            assert!(e.contains("Skip ahead"), "{e}");
        }
        assert!(w.read(|s| s.mints[URL].notice.clone().unwrap_or_default().starts_with(LOOKUP_NOTICE)));
        assert!(w.read(|s| s.scan_floor.contains_key(URL)), "no automatic fallback");
        assert_eq!(w.overview()["mints"][0]["canSkip"], true);
        assert!(w.skip_ahead(URL).unwrap_err().contains("couldn't be asked"));
        h.restore500.store(false, Ordering::SeqCst);
        w.skip_ahead(URL).unwrap();
        assert!(counter(&w, &m) >= c0);
        assert!(w.read(|s| s.scan_floor.is_empty() && s.mints[URL].notice.is_none()));
        m.s.lock().unwrap().auto_pay = true;
        let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
        assert_eq!(w.run(&op).unwrap()["state"], "done");
    }

    /// Round 6, #2: skip ahead with NUT-09 working moves the counter one past the highest counter
    /// the phrase signed (another device's coins), not further.
    #[test]
    fn skip_ahead_goes_past_another_devices_coins() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let a = wallet(&d, "a.json", &m);
        mint(&a, &m, 64);
        let c0 = counter(&a, &m);
        sign_many(&a, &m, c0, 250, 250);
        a.change(|s| {
            Wallet::mark_elsewhere(s, URL);
            Ok(())
        })
        .unwrap();
        assert!(a.prepare_mint(URL, "bolt11", "sat", 8, USER).is_ok(), "an invoice needs no outputs");
        a.skip_ahead(URL).unwrap();
        assert_eq!(counter(&a, &m), c0 + 250);
        assert!(a.read(|s| !s.mints[URL].elsewhere));
        m.s.lock().unwrap().auto_pay = true;
        let (op, _) = a.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
        assert_eq!(a.run(&op).unwrap()["state"], "done");
    }

    /// #4 (probe D): a mint answering quotes in the older `paid: bool` format: a paid top-up is
    /// minted and never dropped; an unpaid one is dropped only once it is over by this device's
    /// clock (received + at least an hour), whatever expiry the mint gave.
    #[test]
    fn older_quote_format_is_understood() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = wrap(&m);
        let w = on(&d, "w.json", &h);
        h.legacy_quotes.store(true, Ordering::SeqCst);
        let (paid, _) = w.prepare_mint(URL, "bolt11", "sat", 50, USER).unwrap();
        w.mint_invoice(&paid).unwrap();
        let (unpaid, _) = w.prepare_mint(URL, "bolt11", "sat", 20, USER).unwrap();
        w.mint_invoice(&unpaid).unwrap();
        // The mint's expiry is in the past already: nothing is dropped right away.
        w.expire_quotes();
        assert!(w.read(|s| s.ops.iter().any(|o| o.id == unpaid)));
        let q = w.read(|s| match &s.ops.iter().find(|o| o.id == paid).unwrap().kind {
            OpKind::Mint { quote, .. } => quote.clone().unwrap(),
            _ => unreachable!(),
        });
        m.s.lock().unwrap().quotes.get_mut(&q).unwrap().1 = "PAID".into();
        assert_eq!(w.run(&paid).unwrap()["state"], "done");
        assert_eq!(bal(&w), 50);
        // An hour and more later (by this device's clock), the unpaid one goes.
        w.change(|s| {
            for o in s.ops.iter_mut() {
                if let OpKind::Mint { due, .. } = &mut o.kind {
                    *due = Some(1);
                }
            }
            Ok(())
        })
        .unwrap();
        w.expire_quotes();
        assert!(w.read(|s| !s.ops.iter().any(|o| o.id == unpaid)));
    }

    /// Low: the invoice of a move is kept while a payment for it runs, even past its time.
    #[test]
    fn a_move_invoice_being_paid_is_not_expired() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = wallet(&d, "w.json", &m);
        let (inv, _) = w.prepare_mint(URL, "bolt11", "sat", 20, USER).unwrap();
        w.mint_invoice(&inv).unwrap();
        w.change(|s| {
            for o in s.ops.iter_mut() {
                if let OpKind::Mint { due, target, expiry, .. } = &mut o.kind {
                    *due = Some(1);
                    *expiry = Some(1);
                    *target = true;
                }
            }
            let mut pay = s.ops[0].clone();
            pay.id = "pay".into();
            pay.kind = OpKind::Melt { invoice: "lnbc".into(), quote: "mq".into(), reserve: 0, inputs: vec![], pays: Some(inv.clone()), proof: None, proven_at: None, by_hand: None };
            s.ops.push(pay);
            Ok(())
        })
        .unwrap();
        w.expire_quotes();
        assert!(w.read(|s| s.ops.iter().any(|o| o.id == inv)));
        w.change(|s| {
            s.ops.retain(|o| o.id != "pay");
            Ok(())
        })
        .unwrap();
        w.expire_quotes();
        assert!(w.read(|s| !s.ops.iter().any(|o| o.id == inv)));
    }

    /// Round 6, #5: the same mint under a second address is refused, naming the entry there,
    /// and nothing moves between entries; a token naming the second address is taken in at the
    /// entry already there.
    #[test]
    fn the_same_mint_under_two_addresses() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let h = wrap(&m);
        let w = Wallet::open(d.path().join("w.json"), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
        // A token names URL: the wallet adds it by itself.
        let src = Wallet::open(d.path().join("src.json"), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
        src.add_mint(URL, Route::Tor).unwrap();
        mint(&src, &m, 32);
        let t = src.send(URL, "sat", 16).unwrap()["token"].as_str().unwrap().to_string();
        let op = w.receive(&t, USER, true, "receive", None, None).unwrap();
        w.run(&op).unwrap();
        assert!(w.read(|s| s.mints[URL].auto));
        // The user adds the same keysets under another address: refused, naming URL.
        let e = w.add_mint(USER_MINT, Route::Tor).unwrap_err();
        assert!(e.contains("same keysets") && e.contains(URL), "{e}");
        assert!(w.read(|s| s.mints.len() == 1 && s.mints[URL].keysets.iter().any(|k| k.id == m.id)));
        // A token naming the other address lands at URL.
        let src2 = Wallet::open(d.path().join("src2.json"), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
        src2.add_mint(USER_MINT, Route::Tor).unwrap();
        let p = src.send(URL, "sat", 16).unwrap()["token"].as_str().unwrap().to_string();
        let op = src2.receive(&p, USER, true, "receive", None, None).unwrap();
        src2.run(&op).unwrap();
        let t2 = src2.send(USER_MINT, "sat", 16).unwrap()["token"].as_str().unwrap().to_string();
        let op = w.receive(&t2, USER, true, "receive", None, None).unwrap();
        w.run(&op).unwrap();
        assert!(w.read(|s| s.mints.len() == 1));
        assert_eq!(bal(&w), 32);
        assert!(w.send(URL, "sat", 32).unwrap()["token"].is_string());
    }

    /// Low: an unfinished operation's output from an older version, without its counter, keeps a
    /// lookup from freeing any counter (it could be one of them).
    #[test]
    fn an_output_without_its_counter_frees_nothing() {
        let d = tempfile::tempdir().unwrap();
        let m = Mock::new();
        let w = wallet(&d, "w.json", &m);
        mint(&w, &m, 64);
        let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
        let k = m.id.to_string();
        let c = counter(&w, &m);
        w.change(|s| {
            let id = Id::from_str(&k).unwrap();
            let mut outs = Wallet::make_outputs(s, id, &[8], false, USER)?;
            outs[0].counter = None;
            s.ops.iter_mut().find(|o| o.id == op).unwrap().outputs = outs;
            // A gap below the counter a lookup would otherwise free.
            s.counters.insert(k.clone(), c + 50);
            Ok(())
        })
        .unwrap();
        w.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
        assert!(w.read(|s| s.spare.get(&k).is_none_or(|x| x.is_empty())));
        assert!(counter(&w, &m) >= c + 50);
    }

    /// Round 6: the reviewer's probes, asserting what the wallet does now.
    mod round6 {
        use super::*;

        /// #3 (probe A): lost counters count in full, so a run of them can't push later coins
        /// past what a restore looks through: the wallet answers "busy" first, and once the
        /// mint answers again the unsigned ones are reused below the next coins.
        #[test]
        fn p6a_lost_counters_keep_the_restore_gap() {
            let d = tempfile::tempdir().unwrap();
            let m = Mock::new();
            let h = wrap(&m);
            let w = on(&d, "w.json", &h);
            mint(&w, &m, 64);
            w.change(|s| {
                s.mints.get_mut(URL).unwrap().proofs.retain(|p| u64::from(p.amount) == 32);
                Ok(())
            })
            .unwrap();
            h.restore500.store(true, Ordering::SeqCst);
            h.refuse_swap.store(true, Ordering::SeqCst);
            let mut busy = false;
            for _ in 0..120 {
                let e = w.send(URL, "sat", 3).unwrap_err();
                if e.starts_with("busy") {
                    busy = true;
                    break;
                }
            }
            assert!(busy, "the wallet never said busy");
            let k = m.id.to_string();
            let lost = w.read(|s| s.lost.get(&k).map_or(0, |l| l.len()));
            assert!(lost <= MAX_UNSETTLED, "{lost}");
            h.refuse_swap.store(false, Ordering::SeqCst);
            h.restore500.store(false, Ordering::SeqCst);
            mint(&w, &m, 8);
            let d2 = tempfile::tempdir().unwrap();
            let f = Wallet::open(d2.path().join("f.json"), m.clone(), m.clone(), Arc::new(|_: &str| {})).unwrap();
            f.restore_from_phrase(&words(&w), &[URL.to_string()], true).unwrap();
            // Everything the phrase holds unspent: the 64 (only the 32 kept here; the rest is
            // still unspent at the mint) and the 8 made after the run of lost counters.
            assert_eq!(bal(&f), 64 + 8);
        }

        /// E: a lookup cut short by a failing checkstate, with an exact send in between,
        /// credits each coin once.
        #[test]
        fn p6e_resume_credits_once() {
            let d = tempfile::tempdir().unwrap();
            let m = Mock::new();
            let a = wallet(&d, "a.json", &m);
            mint(&a, &m, 64);
            let base = counter(&a, &m);
            sign_many(&a, &m, base, 700, 700);
            let b = Wallet::open(d.path().join("b.json"), m.clone(), m.clone(), Arc::new(|_: &str| {})).unwrap();
            let n = m.checkstates.load(Ordering::SeqCst);
            m.s.lock().unwrap().checkstate_budget = Some(n + 3);
            b.restore_from_phrase(&words(&a), &[URL.to_string()], false).unwrap();
            let t = b.send(URL, "sat", 1).unwrap()["token"].as_str().unwrap().to_string();
            let o = wallet(&d, "o.json", &m);
            let op = o.receive(&t, USER, false, "receive", None, None).unwrap();
            o.run(&op).unwrap();
            m.s.lock().unwrap().checkstate_budget = None;
            for _ in 0..3 {
                b.restore_from_phrase(&words(&a), &[URL.to_string()], true).unwrap();
            }
            assert_eq!(bal(&b), 64 + 700 - 1);
        }

        /// #1 (probe B, live on a CDK mint with on-chain/BOLT12, e.g. MINT_C=…:3403): a top-up
        /// whose quote has no expiry is never dropped. Also: apps mint only by bolt11/allowance.
        #[test]
        fn p6b_live_quote_without_expiry_is_kept() {
            let Ok(url) = std::env::var("MINT_C") else { return };
            let d = tempfile::tempdir().unwrap();
            let net = Arc::new(crate::http::Direct::default());
            let w = Wallet::open(d.path().join("w.json"), net.clone(), net, Arc::new(|_: &str| {})).unwrap();
            let url = w.add_mint(&url, Route::Direct).unwrap()["mint"].as_str().unwrap().to_string();
            for method in ["onchain", "bolt12"] {
                let (op, _) = w.prepare_mint(&url, method, "sat", 10, USER).unwrap();
                w.mint_invoice(&op).unwrap();
                w.change(|s| {
                    if let Some(OpKind::Mint { due, .. }) = s.ops.iter_mut().find(|o| o.id == op).map(|o| &mut o.kind) {
                        *due = Some(now_ms() / 1000 - QUOTE_GRACE_S - 1);
                    }
                    Ok(())
                })
                .unwrap();
                w.expire_quotes();
                assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "{method} top-up dropped while still payable");
            }
        }

        /// #1, without a live mint: a quote with no expiry, or of another method than bolt11,
        /// is never dropped; a custom method's `amount_paid: 0` isn't "unpaid".
        #[test]
        fn quotes_without_expiry_are_never_over() {
            assert!(!quote_over(None, Some(1), now_ms() / 1000));
            assert!(quote_over(Some(1), Some(1), now_ms() / 1000));
            assert!(!crate::mint::quote_unpaid(&json!({ "amount_paid": 0 })));
            assert!(crate::mint::quote_nothing_paid(&json!({ "amount_paid": 0 })));
            assert!(crate::mint::quote_unpaid(&json!({ "state": "UNPAID" })));
            let d = tempfile::tempdir().unwrap();
            let m = Mock::new();
            let w = wallet(&d, "w.json", &m);
            let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
            w.mint_invoice(&op).unwrap();
            w.change(|s| {
                if let Some(OpKind::Mint { method, due, expiry, .. }) = s.ops.iter_mut().find(|o| o.id == op).map(|o| &mut o.kind) {
                    *method = "onchain".into();
                    *expiry = Some(1);
                    *due = Some(1);
                }
                Ok(())
            })
            .unwrap();
            w.expire_quotes();
            assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "a non-bolt11 top-up was dropped");
        }

        /// #6 (probe F): a restore that fails at a mint the user only named drops it with its
        /// lookup floor; the same keysets under another address work afterwards.
        #[test]
        fn p6f_no_stale_floor_after_failed_restore() {
            let d = tempfile::tempdir().unwrap();
            let m = Mock::new();
            let h = wrap(&m);
            let a = wallet(&d, "a.json", &m);
            mint(&a, &m, 64);
            let w = Wallet::open(d.path().join("w.json"), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
            let n = m.checkstates.load(Ordering::SeqCst);
            m.s.lock().unwrap().checkstate_budget = Some(n);
            w.restore_from_phrase(&words(&a), &[USER_MINT.to_string()], false).unwrap();
            assert!(w.read(|s| !s.scan_floor.contains_key(USER_MINT) && !s.scan_pos.contains_key(USER_MINT)));
            m.s.lock().unwrap().checkstate_budget = None;
            w.add_mint(URL, Route::Tor).unwrap();
            m.s.lock().unwrap().auto_pay = true;
            let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
            assert_eq!(w.run(&op).unwrap()["state"], "done");
        }

        /// #2 (probe G): a phrase restored at a mint without NUT-09 where another device used
        /// counters. No invoice is handed out while the lookup can't be done; after Skip ahead
        /// a top-up is minted.
        #[test]
        fn p6g_no_restore_mint_skip_ahead_then_top_up() {
            let d = tempfile::tempdir().unwrap();
            let m = Mock::new();
            let h = wrap(&m);
            let a = wallet(&d, "a.json", &m);
            mint(&a, &m, 64);
            let b = Wallet::open(d.path().join("b.json"), h.clone(), h.clone(), Arc::new(|_: &str| {})).unwrap();
            b.add_mint(URL, Route::Tor).unwrap();
            h.no_restore.store(true, Ordering::SeqCst);
            b.restore_from_phrase(&words(&a), &[URL.to_string()], true).unwrap();
            m.s.lock().unwrap().auto_pay = true;
            assert!(b.prepare_mint(URL, "bolt11", "sat", 8, USER).is_err());
            // No jump without the mint's answer any more (decision 3: nothing is given up blind).
            assert!(b.skip_ahead(URL).is_err());
            h.no_restore.store(false, Ordering::SeqCst);
            b.skip_ahead(URL).unwrap();
            let (op, _) = b.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
            assert_eq!(b.run(&op).unwrap()["state"], "done");
        }

        /// #2: a paid top-up whose outputs the mint refuses (signed before by the phrase) at a
        /// mint that can't be asked about them gets fresh outputs and is minted.
        #[test]
        fn a_paid_top_up_is_rekeyed_when_the_mint_cant_be_asked() {
            let d = tempfile::tempdir().unwrap();
            let m = Mock::new();
            let h = wrap(&m);
            let w = on(&d, "w.json", &h);
            mint(&w, &m, 64);
            let k = m.id.to_string();
            m.s.lock().unwrap().auto_pay = true;
            let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 8, USER).unwrap();
            w.mint_invoice(&op).unwrap();
            // Outputs on counters the mint signed already (as if another device used them).
            w.change(|s| {
                s.counters.insert(k.clone(), 0);
                let id = Id::from_str(&k).unwrap();
                let outs = Wallet::make_outputs(s, id, &split(8), false, USER)?;
                s.ops.iter_mut().find(|o| o.id == op).unwrap().outputs = outs;
                Ok(())
            })
            .unwrap();
            h.no_restore.store(true, Ordering::SeqCst);
            let before = bal(&w);
            let mut last = String::new();
            for _ in 0..3 {
                match w.run(&op) {
                    Ok(v) if v["state"] == "done" => {
                        last = "done".into();
                        break;
                    }
                    Ok(v) => last = v.to_string(),
                    Err(e) => last = e,
                }
            }
            assert_eq!(last, "done", "{last}");
            assert_eq!(bal(&w), before + 8);
        }
    }
}

// ---- invariants hardening (0.2.7, docs/INVARIANTS.md) ----

/// K7: a keyset whose NUT-13 derivation input (for a 00… id, its first 8 bytes mod 2^31-1)
/// equals that of a keyset the wallet uses is refused: at another mint, and in another unit at
/// the same mint. A mint could pick such an id to learn another mint's coin secrets.
#[test]
fn a_keyset_with_a_colliding_derivation_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let b = m.id.to_bytes();
    let v = u64::from_be_bytes(b[..8].try_into().unwrap()) + 0x7FFF_FFFF;
    let id2 = Id::from_str(&hex::encode(v.to_be_bytes())).unwrap();
    assert_ne!(id2, m.id);
    assert_eq!(u32::from(id2), u32::from(m.id), "the same derivation input");
    let ks = |id: Id, unit: &str| -> KeySetInfo { serde_json::from_value(json!({ "id": id, "unit": unit, "active": true, "input_fee_ppk": 0 })).unwrap() };
    let e = w.read(|s| Wallet::no_collision(s, "https://other.test", &[ks(id2, "sat")])).unwrap_err();
    assert!(e.contains("same coin secrets"), "{e}");
    assert!(w.read(|s| Wallet::no_collision(s, URL, &[ks(m.id, "sat"), ks(id2, "usd")])).is_err(), "another unit at the same mint");
    assert!(w.read(|s| Wallet::no_collision(s, URL, &[ks(m.id, "sat")])).is_ok());
}

/// Decision 9: a received coin carrying a DLEQ proof that doesn't prove the mint's key is
/// refused before anything is asked of the mint; coins without one are taken (and checked by
/// the swap).
#[test]
fn a_token_with_a_bad_dleq_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let a = wallet(&d, "a.json", &m);
    mint(&a, &m, 8);
    let mut p = a.read(|s| s.mints[URL].proofs[0].clone());
    let one = "0000000000000000000000000000000000000000000000000000000000000001";
    p.dleq = Some(serde_json::from_value(json!({ "e": one, "s": one, "r": one })).unwrap());
    let t = cashu::nuts::Token::new(cashu::mint_url::MintUrl::from_str(URL).unwrap(), vec![p], None, cashu::nuts::CurrencyUnit::Sat).to_string();
    let swaps = m.swaps.load(Ordering::SeqCst);
    let e = w.receive(&t, USER, false, "receive", None, None).unwrap_err();
    assert!(e.contains("doesn't prove the mint's key"), "{e}");
    assert_eq!(m.swaps.load(Ordering::SeqCst), swaps);
}

// ---- 0.2.7 audit (docs/INVARIANTS.md, 0.2.8) ----

/// H1 / F16: a mint that shows a preimage but calls the melt UNPAID was paid: the coins never
/// come back (they would be spent twice: once for the invoice, once again by the wallet).
#[test]
fn a_melt_with_a_preimage_is_never_failed() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_state = "UNPAID".into();
        s.melt_preimage = Some("00".repeat(32));
        s.melt_take = false;
    }
    let (op, _) = w.prepare_melt(URL, "sat", "lnbcrt100n1audit", 100, None).unwrap();
    let before = bal(&w);
    assert!(before < 64);
    let e = w.run(&op).unwrap_err();
    assert!(e.contains("proof that the invoice was paid"), "{e}");
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "the payment was dropped");
    assert_eq!(bal(&w), before, "coins of a proven payment came back");
    // The mint takes the coins and says FAILED, with the preimage: finished as paid.
    {
        let mut s = m.s.lock().unwrap();
        s.melt_state = "FAILED".into();
        let ys: Vec<String> = w.read(|st| st.ops.iter().find(|o| o.id == op).map(|o| if let OpKind::Melt { inputs, .. } = &o.kind { inputs.iter().map(|p| p.y().unwrap().to_hex()).collect() } else { vec![] }).unwrap());
        s.spent.extend(ys);
    }
    let r = w.run(&op).unwrap();
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(bal(&w), before);
}

/// H2: `amount_paid` above 0 is never "unpaid", whatever the state says.
#[test]
fn a_quote_with_something_paid_is_never_unpaid() {
    assert!(!crate::mint::quote_unpaid(&json!({ "state": "UNPAID", "amount_paid": 5 })));
    assert!(!crate::mint::quote_nothing_paid(&json!({ "state": "UNPAID", "amount_paid": 5 })));
    assert!(crate::mint::quote_unpaid(&json!({ "state": "UNPAID", "amount_paid": 0 })));
}

/// H2 / M2: an invoice not yet over stays with its mint, even forced: it may still be paid.
#[test]
fn a_live_unpaid_invoice_keeps_its_mint_even_forced() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
    w.mint_invoice(&op).unwrap();
    assert!(w.remove_mint(URL, true).is_err(), "a live invoice was dropped");
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)));
}

/// H3: coins found again for an operation (NUT-09) that the mint holds as PENDING are not
/// credited; the operation waits until the mint says where they stand.
#[test]
fn restored_pending_outputs_are_not_credited() {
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
    {
        let mut s = m.s.lock().unwrap();
        s.lose_swap_answer = false;
        s.all_pending = true;
    }
    let e = b.run(&op).unwrap_err();
    assert!(e.contains("held at the mint"), "{e}");
    assert_eq!(bal(&b), 0, "pending coins were credited");
    assert!(b.read(|s| s.ops.iter().any(|o| o.id == op)));
    m.s.lock().unwrap().all_pending = false;
    assert_eq!(b.run(&op).unwrap()["state"], "done");
    assert_eq!(bal(&b), 64);
}

/// M1: "Token is pending" and "Quote is pending" settle nothing.
#[test]
fn pending_refusals_are_not_definitive() {
    assert!(!definitive("the mint refused (400): Token is pending (code 11005)"));
    assert!(!definitive("the mint refused (400): Quote is pending (code 20005)"));
    assert!(definitive("the mint refused (400): Transaction unbalanced (code 11002)"));
}

/// R4 / guarantee 2: a restore sets the counter to max(current, last signed + 1); given-back
/// counters below it stay in the pool and never step it back.
#[test]
fn a_restore_never_steps_the_counter_back() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 8);
    let signed = counter(&w, &m);
    // Counters handed out above the signed ones and finished without the mint signing them.
    let a = w.outputs(m.id, &[1, 1, 1, 1], false).unwrap();
    let _held = w.outputs(m.id, &[1], false).unwrap();
    w.change(|s| {
        Wallet::give_back(s, &a);
        Ok(())
    })
    .unwrap();
    let before = counter(&w, &m);
    assert_eq!(before, signed + 5);
    w.rescan_locked(URL).unwrap();
    assert_eq!(counter(&w, &m), before, "the restore stepped the counter back");
}

/// K7 history: a keyset colliding with one of a mint since removed is still refused.
#[test]
fn a_collision_with_a_removed_mints_keyset_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    w.remove_mint(URL, false).unwrap();
    let b = m.id.to_bytes();
    let v = u64::from_be_bytes(b[..8].try_into().unwrap()) + 0x7FFF_FFFF;
    let id2 = Id::from_str(&hex::encode(v.to_be_bytes())).unwrap();
    let ks: KeySetInfo = serde_json::from_value(json!({ "id": id2, "unit": "sat", "active": true, "input_fee_ppk": 0 })).unwrap();
    let e = w.read(|s| Wallet::no_collision(s, "https://other.test", &[ks])).unwrap_err();
    assert!(e.contains("same coin secrets"), "{e}");
}

// ---- 0.2.8 audit (docs/INVARIANTS.md, 0.2.9) ----

fn melt_ys(w: &Wallet, op: &str) -> Vec<String> {
    w.read(|st| st.ops.iter().find(|o| o.id == op).map(|o| if let OpKind::Melt { inputs, .. } = &o.kind { inputs.iter().map(|p| p.y().unwrap().to_hex()).collect() } else { vec![] }).unwrap())
}

/// #1 / F16: a proof once shown is written down; a later answer without it neither pays again
/// nor fails the payment. The user may finish it as paid, without the change.
#[test]
fn a_proof_once_shown_is_kept() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_state = "UNPAID".into();
        s.melt_preimage = Some("00".repeat(32));
        s.melt_take = false;
    }
    let (op, _) = w.prepare_melt(URL, "sat", "lnbcrt100n1sticky", 100, None).unwrap();
    let before = bal(&w);
    assert!(w.run(&op).is_err());
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op && matches!(&o.kind, OpKind::Melt { proof: Some(_), .. }))), "the proof wasn't written down");
    // The mint forgets the preimage.
    m.s.lock().unwrap().melt_preimage = None;
    let e = w.run(&op).unwrap_err();
    assert!(e.contains("proof"), "{e}");
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "a proven payment was dropped");
    assert_eq!(bal(&w), before, "coins of a proven payment came back");
    // The user's way out: paid, without change, once it has waited a while (0.2.9 audit, F4).
    assert!(w.finish_proven(&op).is_err(), "offered right after the proof was seen");
    age_proof(&w, &op);
    assert_eq!(w.finish_proven(&op).unwrap()["state"], "done");
    // It stays, finished by hand, holding its blank outputs (0.2.9 audit, F2).
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op && matches!(&o.kind, OpKind::Melt { by_hand: Some(_), .. }))));
    assert_eq!(bal(&w), before);
}

/// #1: only a proven payment can be finished as paid by the user.
#[test]
fn only_a_proven_payment_can_be_finished_by_hand() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_state = "PENDING".into();
    }
    let (op, _) = w.prepare_melt(URL, "sat", "lnbcrt100n1byhand", 100, None).unwrap();
    assert!(w.finish_proven(&op).is_err());
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)));
}

/// #2: removing a mint never drops the invoice of a move whose payment runs at another mint.
#[test]
fn removing_a_mint_keeps_a_move_invoice_being_paid() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let (inv, _) = w.prepare_mint(URL, "bolt11", "sat", 20, USER).unwrap();
    w.mint_invoice(&inv).unwrap();
    w.change(|s| {
        for o in s.ops.iter_mut() {
            if let OpKind::Mint { due, target, expiry, .. } = &mut o.kind {
                *due = Some(1);
                *expiry = Some(1);
                *target = true;
            }
        }
        let mut pay = s.ops[0].clone();
        pay.id = "pay".into();
        pay.mint = "https://other.test".into();
        pay.kind = OpKind::Melt { invoice: "lnbc".into(), quote: "mq".into(), reserve: 0, inputs: vec![], pays: Some(inv.clone()), proof: None, proven_at: None, by_hand: None };
        s.ops.push(pay);
        Ok(())
    })
    .unwrap();
    assert!(w.remove_mint(URL, false).is_err(), "the mint went with a move's invoice being paid");
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == inv)));
    assert!(w.remove_mint(URL, true).is_err());
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == inv)));
}

/// #3: "Quote is pending" on the quote's state, or on the melt, never fails the payment.
#[test]
fn a_pending_refusal_never_fails_a_payment() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_state = "UNPAID".into();
        s.melt_quote_err = Some(("Quote is pending".into(), 20005));
    }
    let (op, _) = w.prepare_melt(URL, "sat", "lnbcrt100n1pend", 100, None).unwrap();
    let before = bal(&w);
    assert!(w.run(&op).is_err());
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "a pending quote failed the payment");
    assert_eq!(bal(&w), before);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_quote_err = None;
        s.melt_err = Some(("Quote is pending".into(), 20005));
    }
    assert!(w.run(&op).is_err());
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "a pending melt refusal failed the payment");
    assert_eq!(bal(&w), before);
    // A definitive refusal with an unpaid quote still gives the coins back.
    m.s.lock().unwrap().melt_err = Some(("Transaction unbalanced".into(), 11002));
    assert!(w.run(&op).is_err());
    assert!(w.read(|s| !s.ops.iter().any(|o| o.id == op)));
    assert_eq!(bal(&w), 64);
}

/// #4: the day a forced removal waits for an invoice without an expiry counts from when the
/// quote was asked for, not from when the operation was written down; dropping one says so.
#[test]
fn a_forced_removal_counts_from_the_quote() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let (op, _) = w.prepare_mint(URL, "bolt11", "sat", 10, USER).unwrap();
    w.change(|s| {
        s.ops.iter_mut().for_each(|o| o.created_at = 1);
        Ok(())
    })
    .unwrap();
    w.mint_invoice(&op).unwrap();
    assert!(w.remove_mint(URL, true).is_err(), "a fresh invoice was dropped");
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)));
    w.change(|s| {
        for o in s.ops.iter_mut() {
            if let OpKind::Mint { quote_at, .. } = &mut o.kind {
                *quote_at = Some(1);
            }
        }
        Ok(())
    })
    .unwrap();
    let r = w.remove_mint(URL, true).unwrap();
    assert!(r["warning"].as_str().is_some_and(|x| x.contains("without an expiry")), "{r}");
}

/// #5: PENDING with a proof and every coin spent is finished as paid.
#[test]
fn a_pending_payment_with_a_proof_and_spent_coins_is_done() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_state = "PENDING".into();
    }
    let (op, _) = w.prepare_melt(URL, "sat", "lnbcrt100n1pendproof", 100, None).unwrap();
    let before = bal(&w);
    assert_eq!(w.run(&op).unwrap()["state"], "pending");
    {
        let mut s = m.s.lock().unwrap();
        s.melted = true;
        s.melt_preimage = Some("11".repeat(32));
        let ys = melt_ys(&w, &op);
        s.spent.extend(ys);
    }
    assert_eq!(w.run(&op).unwrap()["state"], "done");
    assert!(w.read(|s| !s.ops.iter().any(|o| o.id == op)));
    assert_eq!(bal(&w), before);
}

/// #6: `false`, `0`, `""` and `[]` are no proof of payment.
#[test]
fn only_a_real_proof_counts() {
    use crate::mint::payment_proven;
    for v in [json!(false), json!(0), json!(""), json!([]), json!(true), json!(1), json!({})] {
        assert!(!payment_proven(&json!({ "payment_preimage": v.clone() })), "{v}");
        assert!(!payment_proven(&json!({ "payment_proof": v.clone() })), "{v}");
    }
    assert!(payment_proven(&json!({ "payment_preimage": "ab" })));
    assert!(payment_proven(&json!({ "payment_proof": { "preimage": "ab" } })));
}

/// #7: an operation for a mint removed meanwhile isn't written down.
#[test]
fn no_operation_for_a_mint_removed_meanwhile() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let op = Op { id: "orphan".into(), mint: "https://gone.test".into(), unit: "sat".into(), amount: 1, outputs: vec![], kind: OpKind::Swap { inputs: vec![], purpose: "receive".into(), settles: None }, app: USER.into(), grant: None, created_at: now_ms(), error: None };
    assert!(w.add_op_with(op, &[], |_| Ok(vec![])).is_err());
    assert!(w.read(|s| !s.ops.iter().any(|o| o.id == "orphan")));
}

/// #8: a save whose rename fails leaves no complete tmp the next open would adopt.
#[test]
fn a_failed_save_comes_not_back() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let file = d.path().join("w.json");
    let w = wallet(&d, "w.json", &m);
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(file.join("x"), b"x").unwrap();
    assert!(w.change(|s| {
        s.history.clear();
        Ok(())
    })
    .is_err());
    assert!(!file.with_extension("tmp").exists(), "a failed save left its state to be adopted");
}

// ---- 0.2.9 audit (docs/INVARIANTS.md, 0.2.10) ----

/// Makes a written-down proof old enough to be finished by hand.
fn age_proof(w: &Wallet, op: &str) {
    w.change(|s| {
        if let Some(OpKind::Melt { proven_at, .. }) = s.ops.iter_mut().find(|o| o.id == op).map(|o| &mut o.kind) {
            *proven_at = Some(1);
        }
        Ok(())
    })
    .unwrap();
}

/// A payment the mint shows paid with a proof, then (after a crash or a purge) leaves unproven.
fn proven_payment(w: &Wallet, m: &Arc<Mock>, inv: &str) -> String {
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_reserve = 7;
        s.melt_state = "UNPAID".into();
        s.melt_preimage = Some("00".repeat(32));
        s.melt_take = false;
        s.melted = false;
    }
    let (op, _) = w.prepare_melt(URL, "sat", inv, 100, None).unwrap();
    assert!(w.run(&op).is_err());
    age_proof(w, &op);
    op
}

fn blank_counters(w: &Wallet, op: &str) -> BTreeSet<u32> {
    w.read(|s| s.ops.iter().find(|o| o.id == op).map(|o| o.outputs.iter().filter_map(|x| x.counter).collect()).unwrap_or_default())
}

/// F1: the proof of a PAID answer is written down before its change is fetched; a later answer
/// without it (UNPAID, coins unspent) neither fails the payment nor returns its coins.
#[test]
fn a_paid_answers_proof_is_kept_when_the_change_fails() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_reserve = 7;
        s.melt_state = "PAID".into();
        s.melt_preimage = Some("00".repeat(32));
        // The quote already shows PAID with its preimage when first looked at.
        s.melted = true;
        s.melt_take = true;
        s.fail_restore = 1;
    }
    let (op, _) = w.prepare_melt(URL, "sat", "lnbcrt100n1paidproof", 100, None).unwrap();
    let before = bal(&w);
    assert!(w.run(&op).is_err(), "the change fetch failed, so it waits");
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op && matches!(&o.kind, OpKind::Melt { proof: Some(_), .. }))), "the PAID answer's proof wasn't written down");
    // The mint now hides the proof, calls it UNPAID and lets go of the coins.
    let ys = melt_ys(&w, &op);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_state = "UNPAID".into();
        s.melt_preimage = None;
        s.melt_take = false;
        for y in &ys {
            s.spent.remove(y);
        }
    }
    let _ = w.run(&op);
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "a proven payment was dropped");
    assert_eq!(bal(&w), before, "coins of a proven payment came back");
}

/// F2: a payment finished by hand keeps its blank outputs' counters held: a restore of the same
/// phrase doesn't free them, and new outputs never reuse them.
#[test]
fn a_hand_finished_payments_counters_stay_held_through_a_restore() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    let op = proven_payment(&w, &m, "lnbcrt100n1handrestore");
    let blanks = blank_counters(&w, &op);
    assert!(!blanks.is_empty());
    assert_eq!(w.finish_proven(&op).unwrap()["state"], "done");
    w.restore_from_phrase(&words(&w), &[URL.into()], true).unwrap();
    let k = m.id.to_string();
    let spare: BTreeSet<u32> = w.read(|s| s.spare.get(&k).cloned().unwrap_or_default());
    assert!(spare.is_disjoint(&blanks), "a restore freed a hand-finished payment's counters: {spare:?} vs {blanks:?}");
    let before = counter(&w, &m);
    assert!(before > *blanks.iter().max().unwrap(), "the counter stepped back over held outputs");
    mint(&w, &m, 1);
    let used: BTreeSet<u32> = (before..counter(&w, &m)).collect();
    assert!(used.is_disjoint(&blanks));
    assert!(w.read(|s| s.ops.iter().any(|o| o.id == op)), "the restore dropped the hand-finished payment");
}

/// F3: hand-finished payments count in the gap budget: enough of them fill it, and new outputs
/// are refused (with why) rather than leaving a gap a restore can't see past.
#[test]
fn hand_finished_payments_fill_the_budget_not_a_gap() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    let k = m.id.to_string();
    let mut refused = None;
    for i in 0..200 {
        m.s.lock().unwrap().auto_pay = true;
        let r = w.prepare_mint(URL, "bolt11", "sat", 64, USER).and_then(|(op, _)| w.run(&op));
        if let Err(e) = r {
            refused = Some(e);
            break;
        }
        {
            let mut s = m.s.lock().unwrap();
            s.melt_amount = 10;
        s.melt_reserve = 7;
            s.melt_state = "UNPAID".into();
            s.melt_preimage = Some("00".repeat(32));
            s.melt_take = false;
            s.melted = false;
        }
        match w.prepare_melt(URL, "sat", &format!("lnbcrt100n1budget{i}"), 100, None) {
            Ok((op, _)) => {
                assert!(w.run(&op).is_err());
                age_proof(&w, &op);
                w.finish_proven(&op).unwrap();
            }
            Err(e) => {
                refused = Some(e);
                break;
            }
        }
        assert!(w.read(|s| Wallet::unsettled(s, &k)) <= MAX_UNSETTLED);
    }
    let e = refused.expect("the budget never filled");
    assert!(e.contains("busy") && e.contains("by hand"), "{e}");
    assert!(w.read(|s| Wallet::unsettled(s, &k)) <= MAX_UNSETTLED);
}

/// F2: change the mint signs after a payment was finished by hand is taken in by the normal
/// run; the mint isn't marked "phrase used elsewhere" and the payment isn't counted twice.
#[test]
fn change_after_a_hand_finish_is_taken_in() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    let op = proven_payment(&w, &m, "lnbcrt100n1latechange");
    let before = bal(&w);
    w.finish_proven(&op).unwrap();
    let paid_entries = w.read(|s| s.history.iter().filter(|h| h.kind == "paid").count());
    // The mint finally finishes it: takes the coins and signs change on the first blank outputs.
    let outs = w.read(|s| s.ops.iter().find(|o| o.id == op).unwrap().outputs.clone());
    let ys = melt_ys(&w, &op);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_state = "PAID".into();
        for y in &ys {
            s.spent.insert(y.clone());
        }
        let first: Vec<BlindedMessage> = Wallet::blinded(&outs[..2]).unwrap();
        m.sign(&mut s, &first).unwrap();
    }
    w.run(&op).unwrap();
    assert!(w.read(|s| !s.ops.iter().any(|o| o.id == op)), "the payment wasn't ended by its change");
    assert_eq!(bal(&w), before + 2, "the change wasn't taken in");
    assert!(w.read(|s| !s.mints[URL].elsewhere), "late change read as another device's");
    assert_eq!(w.read(|s| s.history.iter().filter(|h| h.kind == "paid").count()), paid_entries, "paid counted twice");
}

/// F4: a proven payment isn't offered for finishing by hand until it has waited.
#[test]
fn a_fresh_proof_is_not_offered_for_finishing_by_hand() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    {
        let mut s = m.s.lock().unwrap();
        s.melt_amount = 10;
        s.melt_reserve = 7;
        s.melt_state = "UNPAID".into();
        s.melt_preimage = Some("00".repeat(32));
        s.melt_take = false;
    }
    let (op, _) = w.prepare_melt(URL, "sat", "lnbcrt100n1fresh", 100, None).unwrap();
    assert!(w.run(&op).is_err());
    let shown = |w: &Wallet| w.overview()["operations"].as_array().unwrap().iter().find(|o| o["id"] == op.as_str()).unwrap()["canFinish"].clone();
    assert_eq!(shown(&w), false);
    assert!(w.finish_proven(&op).is_err());
    age_proof(&w, &op);
    assert_eq!(shown(&w), true);
}

/// F5: a temp file left by a save that never got renamed is never adopted on open.
#[test]
fn a_leftover_temp_file_is_never_adopted() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let file = d.path().join("w.json");
    {
        let w = wallet(&d, "w.json", &m);
        mint(&w, &m, 64);
        let mut st = w.read(|s| s.clone());
        st.history.clear();
        if let Some(e) = st.mints.get_mut(URL) {
            e.proofs.clear();
        }
        std::fs::write(file.with_extension("tmp"), serde_json::to_vec(&st).unwrap()).unwrap();
    }
    let w = Wallet::open(file.clone(), m.clone(), m.clone(), Arc::new(|_: &str| {})).unwrap();
    assert_eq!(bal(&w), 64, "an unreported change came back from a temp file");
    assert!(!file.with_extension("tmp").exists());
}

/// 0.2.10 audit (MEDIUM): removing a mint while a payment there is finished by hand, adding it
/// again and restoring the phrase neither frees that payment's blank counters nor credits the
/// coins it paid with (the mint let them go, but the payment is proven: F16).
#[test]
fn a_hand_finished_payment_stays_reserved_across_removing_its_mint() {
    let d = tempfile::tempdir().unwrap();
    let m = Mock::new();
    let w = wallet(&d, "w.json", &m);
    mint(&w, &m, 64);
    let op = proven_payment(&w, &m, "lnbcrt100n1handremove");
    let blanks = blank_counters(&w, &op);
    assert!(!blanks.is_empty());
    let inputs: BTreeSet<String> = w.read(|s| match s.ops.iter().find(|o| o.id == op).map(|o| &o.kind) {
        Some(OpKind::Melt { inputs, .. }) => inputs.iter().map(|p| p.secret.to_string()).collect(),
        _ => BTreeSet::new(),
    });
    assert!(!inputs.is_empty());
    assert_eq!(w.finish_proven(&op).unwrap()["state"], "done");
    let after_finish = bal(&w);
    w.remove_mint(URL, true).unwrap();
    w.add_mint(URL, Route::Tor).unwrap();
    w.restore_from_phrase(&words(&w), &[URL.into()], true).unwrap();
    let k = m.id.to_string();
    let spare: BTreeSet<u32> = w.read(|s| s.spare.get(&k).cloned().unwrap_or_default());
    assert!(spare.is_disjoint(&blanks), "a restore after removing the mint freed a hand-finished payment's counters: {spare:?} vs {blanks:?}");
    let coins: BTreeSet<String> = w.read(|s| s.mints.get(URL).map(|e| e.proofs.iter().map(|p| p.secret.to_string()).collect()).unwrap_or_default());
    assert!(coins.is_disjoint(&inputs), "a restore credited the coins a proven payment paid with");
    assert!(bal(&w) <= after_finish, "balance grew from {after_finish} to {}", bal(&w));
    let before = counter(&w, &m);
    mint(&w, &m, 1);
    let used: BTreeSet<u32> = (before..counter(&w, &m)).collect();
    assert!(used.is_disjoint(&blanks), "a new output reused a hand-finished payment's counter");
}
