//! Model-based randomized test (docs/INVARIANTS.md, "Fuzz"): random sequences of wallet
//! operations against a fault-injecting mock of two mints, with the invariants checked after
//! every step and at the end of every sequence.
//!
//! Replayable: each sequence runs from one seed (the mint keys, the recovery phrase, every
//! choice and every fault come from it). Environment:
//! - `FUZZ_ITERS` sequences (default 24, about a minute), `FUZZ_STEPS` steps each (default 30);
//! - `FUZZ_SEED` the first seed (default 1); sequence i runs seed `FUZZ_SEED + i`;
//! - `FUZZ_ONE=<seed>` runs that one sequence, printing every step.
//!
//! Faults: requests that never arrive (timeout, 503, 429), answers lost after the mint acted,
//! a crash mid-operation (the wallet is reopened from its file), keyset rotation, a second
//! device on the same phrase, no NUT-19 (a repeated request is served again, not replayed),
//! hostile answers (forged or extra signatures, stripped DLEQ, wrong keys, garbage), forged and
//! spent tokens handed to the wallet by apps, a mint copying another's keyset (K7), a mint
//! listing a keyset whose 31-bit derivation residue collides with a known one (K7, also after
//! the mint it collides with was removed) and a mint without NUT-09 (decisions 5/6).
//! Since 0.2.8 (0.2.7 audit): a melt the mint proves paid (preimage) while calling it UNPAID or
//! FAILED (F16); checkstate answers that are partial, garbled, or transiently PENDING (no coin
//! answered PENDING may be credited, A8); a crash before a request as well as after (every
//! request follows a write, so both sides of every persist/await boundary); and the restore
//! checks R1/A1 in their weaker, still-true form when a second device or a rolled-back file
//! is in play.
use super::*;
use cashu::dhke::{hash_to_curve, sign_message, verify_message};
use cashu::nuts::Keys;
use sha2::Digest;
use std::collections::HashSet;

const M1: &str = "https://fz1.test";
const M2: &str = "https://fz2.test";
/// Serves M1's keyset as its own (K7): never added.
const COPY: &str = "https://copycat.test";
/// Doesn't say it serves NUT-09 (decisions 5/6): never added.
const NO9: &str = "https://no9.test";
/// Lists a keyset whose 31-bit derivation residue equals M1's first keyset's (K7): never added.
const COLL: &str = "https://collide.test";

/// A keyset id with the same NUT-13 derivation input as `id` (a `00` id: same first 8 bytes
/// mod 2^31 - 1).
fn colliding(id: &Id) -> Id {
    let b = id.to_bytes();
    let v = u64::from_be_bytes(b[..8].try_into().unwrap()) + 0x7FFF_FFFF;
    Id::from_str(&hex::encode(v.to_be_bytes())).unwrap()
}
const APP: &str = "fuzz_app";
const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, permille: u64) -> bool {
        self.below(1000) < permille
    }
}

struct Ks {
    id: Id,
    keys: Keys,
    sk: BTreeMap<u64, SecretKey>,
    active: bool,
}

fn keyset(seed: u64, mint: &str, n: u64) -> Ks {
    let mut sk = BTreeMap::new();
    let mut pk = BTreeMap::new();
    for i in 0..16u64 {
        let h = sha2::Sha256::digest(format!("{seed}/{mint}/{n}/{i}").as_bytes());
        let k = SecretKey::from_slice(&h).unwrap();
        pk.insert(Amount::from(1u64 << i), k.public_key());
        sk.insert(1u64 << i, k);
    }
    let keys = Keys::new(pk);
    Ks { id: Id::v1_from_keys(&keys), keys, sk, active: true }
}

struct Melt {
    amount: u64,
    invoice: String,
    state: String,
    ys: Vec<String>,
    sum_in: u64,
    outs: Vec<BlindedMessage>,
    change: Vec<BlindSignature>,
    /// A proof of payment the mint shows (F16).
    preimage: Option<String>,
    /// The mint stopped showing the proof (purged, stale answer) after the wallet saw it: the
    /// wallet must remember it (0.2.8 audit, #1).
    hidden: bool,
}

#[derive(Default)]
struct Mt {
    kss: Vec<Ks>,
    /// Blinded message → its signature and the request that got it signed.
    signed: BTreeMap<String, (BlindSignature, String)>,
    spent: HashSet<String>,
    pending: HashSet<String>,
    /// quote → amount, state, request
    quotes: BTreeMap<String, (u64, String, String)>,
    melts: BTreeMap<String, Melt>,
}

fn bad(d: &str, code: u64) -> (u16, Vec<u8>) {
    (400, json!({ "detail": d, "code": code }).to_string().into_bytes())
}
fn okj(v: Value) -> (u16, Vec<u8>) {
    (200, v.to_string().into_bytes())
}
fn binary_of(mut a: u64) -> Vec<u64> {
    let mut v = vec![];
    let mut b = 1;
    while a > 0 {
        if a & 1 == 1 {
            v.push(b);
        }
        a >>= 1;
        b <<= 1;
    }
    v
}
fn amount_of(invoice: &str) -> Option<u64> {
    invoice.strip_prefix("lnfz")?.split('n').next()?.parse().ok()
}

impl Mt {
    fn ks(&self, id: &Id) -> Option<&Ks> {
        self.kss.iter().find(|k| &k.id == id)
    }
    fn valid(&self, p: &Proof) -> bool {
        let Some(k) = self.ks(&p.keyset_id).and_then(|k| k.sk.get(&u64::from(p.amount))) else { return false };
        verify_message(k, p.c, &p.secret.to_bytes()).is_ok()
    }
    fn sign(&mut self, outs: &[(BlindedMessage, u64)], key: &str) -> Vec<BlindSignature> {
        let mut v = vec![];
        for (o, a) in outs {
            let ks = self.ks(&o.keyset_id).unwrap();
            let k = &ks.sk[a];
            let c = sign_message(k, &o.blinded_secret).unwrap();
            let sig = BlindSignature::new(Amount::from(*a), c, ks.id, &o.blinded_secret, k).unwrap();
            self.signed.insert(o.blinded_secret.to_hex(), (sig.clone(), key.to_string()));
            v.push(sig);
        }
        v
    }
}

struct World {
    rng: Rng,
    seed: u64,
    mints: BTreeMap<&'static str, Mt>,
    faults: bool,
    /// The wallet "crashed": every request of its device fails until it is reopened.
    crashed: HashSet<&'static str>,
    second: bool,
    violations: Vec<String>,
    n: u64,
    /// Faults injected: request lost before, answer lost after, crash, hostile answer.
    stats: [u64; 4],
    /// Coins (Y) a checkstate answered PENDING during the current step (A8).
    told_pending: HashSet<String>,
    /// Mint quotes whose invoice a melt the mint proved paid paid (F16): never dropped.
    proven_invoices: HashSet<String>,
    /// How hard faults come in this sequence: 1 to 3 times the base rates.
    heat: u64,
}

impl World {
    fn id(&mut self, p: &str) -> String {
        self.n += 1;
        format!("{p}{}", self.n)
    }

    /// The other side of an invoice paid: a top-up's quote at either mint.
    fn invoice_paid(&mut self, invoice: &str) {
        for m in self.mints.values_mut() {
            for q in m.quotes.values_mut() {
                if q.2 == invoice && q.1 == "UNPAID" {
                    q.1 = "PAID".into();
                }
            }
        }
    }

    /// Settles a melt as paid: inputs spent, change signed on the first blank outputs.
    fn pay_melt(&mut self, mint: &'static str, q: &str) {
        let fee = self.rng.below(3);
        let m = self.mints.get_mut(mint).unwrap();
        let mt = m.melts.get_mut(q).unwrap();
        for y in &mt.ys {
            m.pending.remove(y);
            m.spent.insert(y.clone());
        }
        let over = mt.sum_in.saturating_sub(mt.amount + fee);
        let amounts = binary_of(over);
        let outs: Vec<(BlindedMessage, u64)> = mt.outs.iter().cloned().zip(amounts).collect();
        mt.state = "PAID".into();
        mt.preimage = Some(format!("{:064x}", mt.amount));
        let inv = mt.invoice.clone();
        let change = m.sign(&outs, &format!("m:{q}"));
        m.melts.get_mut(q).unwrap().change = change;
        self.invoice_paid(&inv);
    }

    /// F16: the mint paid the invoice and shows its preimage, but calls the payment UNPAID or
    /// FAILED. `take`: the coins are spent; else still held (PENDING), or, a third of the time,
    /// let go of (UNSPENT: the mint's own books are wrong, CDK's F16 case).
    fn prove_melt(&mut self, mint: &'static str, q: &str, take: bool) {
        let st = if self.rng.chance(500) { "UNPAID" } else { "FAILED" };
        let release = !take && self.rng.chance(333);
        if take {
            self.pay_melt(mint, q);
        } else {
            let inv = self.mints[mint].melts[q].invoice.clone();
            self.invoice_paid(&inv);
        }
        if release {
            let m = self.mints.get_mut(mint).unwrap();
            let ys = m.melts[q].ys.clone();
            for y in ys {
                m.pending.remove(&y);
            }
        }
        let m = self.mints.get_mut(mint).unwrap();
        let mt = m.melts.get_mut(q).unwrap();
        mt.state = st.into();
        mt.preimage = Some(format!("{:064x}", mt.amount));
        let inv = mt.invoice.clone();
        self.proven_invoices.insert(inv);
    }

    fn fail_melt(&mut self, mint: &'static str, q: &str) {
        let m = self.mints.get_mut(mint).unwrap();
        let mt = m.melts.get_mut(q).unwrap();
        if mt.preimage.is_some() {
            // Proven paid: never failed afterwards.
            return;
        }
        for y in &mt.ys {
            m.pending.remove(y);
        }
        mt.state = "UNPAID".into();
        mt.ys.clear();
    }

    /// Spends coins at the mint directly, as whoever got a token would.
    fn redeem(&mut self, mint: &str, proofs: &[Proof]) {
        let Some(m) = self.mints.get_mut(mint) else { return };
        for p in proofs {
            let y = p.y().unwrap().to_hex();
            if m.valid(p) && !m.pending.contains(&y) {
                m.spent.insert(y);
            }
        }
    }

    /// A token of `amount` from outside: coins signed directly (no DLEQ, like most tokens).
    fn outside_token(&mut self, mint: &'static str, amount: u64, forge: bool) -> String {
        let tag = self.id("x");
        let m = &self.mints[mint];
        let ks = m.kss.iter().rev().find(|k| k.active).unwrap();
        let mut ps = vec![];
        for (i, a) in binary_of(amount).into_iter().enumerate() {
            let secret = format!("{:064x}", u128::from(self.seed as u32) << 64 | (self.n as u128) << 8 | i as u128);
            let y = hash_to_curve(secret.as_bytes()).unwrap();
            let k = if forge { &ks.sk[&(if a == 1 { 2 } else { 1 })] } else { &ks.sk[&a] };
            let c = sign_message(k, &y).unwrap();
            ps.push(serde_json::from_value::<Proof>(json!({ "amount": a, "id": ks.id, "secret": secret, "C": c })).unwrap());
        }
        let _ = tag;
        encode(mint, "sat", &ps).unwrap()
    }

    fn serve(&mut self, who: &'static str, base: &'static str, method: &str, path: &str, b: &Value) -> (u16, Vec<u8>) {
        let src = if base == COPY { M1 } else { base };
        if (method, path) == ("GET", "/v1/info") {
            let nuts = if base == NO9 { json!({ "7": { "supported": true }, "12": { "supported": true } }) } else { json!({ "7": { "supported": true }, "9": { "supported": true }, "12": { "supported": true } }) };
            return okj(json!({ "name": base, "nuts": nuts }));
        }
        if (method, path) == ("GET", "/v1/keysets") && base == COLL {
            let id = colliding(&self.mints[M1].kss[0].id);
            return okj(json!({ "keysets": [{ "id": id, "unit": "sat", "active": true, "input_fee_ppk": 0 }] }));
        }
        if (method, path) == ("GET", "/v1/keysets") {
            let m = &self.mints[src];
            return okj(json!({ "keysets": m.kss.iter().map(|k| json!({ "id": k.id, "unit": "sat", "active": k.active, "input_fee_ppk": 0 })).collect::<Vec<_>>() }));
        }
        if method == "GET" && path.starts_with("/v1/keys") && base == COLL {
            return (404, b"unknown keyset".to_vec());
        }
        if method == "GET" && path.starts_with("/v1/keys") {
            let m = &self.mints[src];
            let want = path.strip_prefix("/v1/keys/");
            let v: Vec<Value> = m.kss.iter().filter(|k| want.map_or(k.active, |w| k.id.to_string() == w)).map(|k| json!({ "id": k.id, "unit": "sat", "keys": k.keys })).collect();
            if v.is_empty() {
                return (404, b"unknown keyset".to_vec());
            }
            return okj(json!({ "keysets": v }));
        }
        if base == COPY || base == NO9 || base == COLL {
            return (404, b"not here".to_vec());
        }
        let quote_id = self.id("q");
        let melt_id = self.id("m");
        let outcome = self.rng.below(10);
        let lie_pending = self.faults && path == "/v1/checkstate" && self.rng.chance(30 * self.heat);
        let (mut told, mut untold): (Vec<String>, Vec<String>) = (vec![], vec![]);
        let m = self.mints.get_mut(base).unwrap();
        let outs = |b: &Value| -> Vec<BlindedMessage> { serde_json::from_value(b["outputs"].clone()).unwrap_or_default() };
        let reuse = |m: &Mt, outs: &[BlindedMessage], key: &str| -> Option<String> {
            outs.iter().find_map(|o| m.signed.get(&o.blinded_secret.to_hex()).filter(|(_, k)| k != key).map(|(_, k)| format!("{who} sent output {} signed for {k} again in {key}", o.blinded_secret.to_hex())))
        };
        let inputs_check = |m: &Mt, ins: &[Proof]| -> Option<(u16, Vec<u8>)> {
            for p in ins {
                if !m.valid(p) {
                    return Some(bad("Token not verified", 10003));
                }
                let y = p.y().unwrap().to_hex();
                if m.spent.contains(&y) {
                    return Some(bad("Token already spent", 11001));
                }
                if m.pending.contains(&y) {
                    return Some(bad("Token is pending", 11005));
                }
            }
            let ys: HashSet<String> = ins.iter().map(|p| p.y().unwrap().to_hex()).collect();
            (ys.len() != ins.len()).then(|| bad("Duplicate inputs", 11007))
        };
        let outputs_check = |m: &Mt, outs: &[BlindedMessage]| -> Option<(u16, Vec<u8>)> {
            for o in outs {
                match m.ks(&o.keyset_id) {
                    None => return Some(bad("Unknown keyset", 12001)),
                    Some(k) if !k.active => return Some(bad("Keyset is inactive", 12002)),
                    Some(k) if !k.sk.contains_key(&u64::from(o.amount)) => return Some(bad("Amount outside of limit", 11006)),
                    _ => {}
                }
            }
            None
        };
        let mut reused = None;
        let r = match (method, path) {
            ("POST", "/v1/mint/quote/bolt11") => {
                let a = b["amount"].as_u64().unwrap_or(0);
                let req = format!("lnfz{a}n{quote_id}");
                m.quotes.insert(quote_id.clone(), (a, "UNPAID".into(), req.clone()));
                okj(json!({ "quote": quote_id, "request": req, "amount": a, "unit": "sat", "state": "UNPAID", "expiry": null, "pubkey": b["pubkey"] }))
            }
            ("GET", p) if p.starts_with("/v1/mint/quote/bolt11/") => {
                let q = p.rsplit('/').next().unwrap();
                match m.quotes.get(q) {
                    Some((a, st, req)) => okj(json!({ "quote": q, "amount": a, "state": st, "request": req, "unit": "sat", "expiry": null })),
                    None => bad("Unknown quote", 20007),
                }
            }
            ("POST", "/v1/mint/bolt11") => {
                let q = b["quote"].as_str().unwrap_or_default().to_string();
                let os = outs(b);
                let key = format!("q:{q}");
                reused = reuse(m, &os, &key);
                match m.quotes.get(&q).cloned() {
                    None => bad("Unknown quote", 20007),
                    Some((_, st, _)) if st == "UNPAID" => bad("Quote not paid", 20001),
                    Some((_, st, _)) if st == "ISSUED" => bad("Quote already issued", 20002),
                    Some((a, _, _)) => {
                        if let Some(e) = outputs_check(m, &os) {
                            e
                        } else if os.iter().any(|o| m.signed.contains_key(&o.blinded_secret.to_hex())) {
                            bad("Blinded Message is already signed", 10002)
                        } else if os.iter().map(|o| u64::from(o.amount)).sum::<u64>() != a {
                            bad("Transaction unbalanced", 11002)
                        } else {
                            let pairs: Vec<_> = os.iter().map(|o| (o.clone(), u64::from(o.amount))).collect();
                            let sigs = m.sign(&pairs, &key);
                            m.quotes.get_mut(&q).unwrap().1 = "ISSUED".into();
                            okj(json!({ "signatures": sigs }))
                        }
                    }
                }
            }
            ("POST", "/v1/swap") => {
                let ins: Vec<Proof> = serde_json::from_value(b["inputs"].clone()).unwrap_or_default();
                let os = outs(b);
                let mut ys: Vec<String> = ins.iter().filter_map(|p| p.y().ok()).map(|y| y.to_hex()).collect();
                ys.sort();
                let key = format!("s:{}", ys.join(","));
                reused = reuse(m, &os, &key);
                if let Some(e) = inputs_check(m, &ins).or_else(|| outputs_check(m, &os)) {
                    e
                } else if os.iter().any(|o| m.signed.contains_key(&o.blinded_secret.to_hex())) {
                    bad("Blinded Message is already signed", 10002)
                } else if sum(&ins) != os.iter().map(|o| u64::from(o.amount)).sum::<u64>() {
                    bad("Transaction unbalanced", 11002)
                } else {
                    for y in ys {
                        m.spent.insert(y);
                    }
                    let pairs: Vec<_> = os.iter().map(|o| (o.clone(), u64::from(o.amount))).collect();
                    okj(json!({ "signatures": m.sign(&pairs, &key) }))
                }
            }
            ("POST", "/v1/restore") => {
                let mut o2 = vec![];
                let mut sg = vec![];
                for o in outs(b) {
                    if let Some((sig, _)) = m.signed.get(&o.blinded_secret.to_hex()) {
                        o2.push(o.clone());
                        sg.push(sig.clone());
                    }
                }
                okj(json!({ "outputs": o2, "signatures": sg }))
            }
            ("POST", "/v1/checkstate") => {
                let st: Vec<Value> = b["Ys"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|y| {
                        let y = y.as_str().unwrap_or_default();
                        let mut st = if m.spent.contains(y) { "SPENT" } else if m.pending.contains(y) { "PENDING" } else { "UNSPENT" };
                        // Another request holds the coin for a moment (A8).
                        if st == "UNSPENT" && lie_pending {
                            st = "PENDING";
                            told.push(y.to_string());
                        } else if st != "PENDING" {
                            untold.push(y.to_string());
                        }
                        json!({ "Y": y, "state": st, "witness": null })
                    })
                    .collect();
                okj(json!({ "states": st }))
            }
            ("POST", "/v1/melt/quote/bolt11") => {
                let inv = b["request"].as_str().unwrap_or_default().to_string();
                match amount_of(&inv) {
                    Some(a) if a > 0 => {
                        m.melts.insert(melt_id.clone(), Melt { amount: a, invoice: inv.clone(), state: "UNPAID".into(), ys: vec![], sum_in: 0, outs: vec![], change: vec![], preimage: None, hidden: false });
                        okj(json!({ "quote": melt_id, "amount": a, "fee_reserve": 2, "state": "UNPAID", "expiry": null, "request": inv, "unit": "sat" }))
                    }
                    _ => bad("Invalid invoice", 20000),
                }
            }
            ("GET", p) if p.starts_with("/v1/melt/quote/bolt11/") => {
                let q = p.rsplit('/').next().unwrap();
                match m.melts.get(q) {
                    Some(mt) => okj(json!({ "quote": q, "amount": mt.amount, "fee_reserve": 2, "state": mt.state, "expiry": null, "request": mt.invoice, "change": mt.change, "payment_preimage": if mt.hidden { None } else { mt.preimage.clone() } })),
                    None => bad("Unknown quote", 20007),
                }
            }
            ("POST", "/v1/melt/bolt11") => {
                let q = b["quote"].as_str().unwrap_or_default().to_string();
                let ins: Vec<Proof> = serde_json::from_value(b["inputs"].clone()).unwrap_or_default();
                let os = outs(b);
                let key = format!("m:{q}");
                reused = reuse(m, &os, &key);
                match m.melts.get(&q).map(|mt| (mt.state.clone(), mt.amount)) {
                    None => bad("Unknown quote", 20007),
                    Some((st, _)) if st == "PAID" => bad("Quote already paid", 20006),
                    Some(_) if m.melts[&q].preimage.is_some() => bad("Quote already paid", 20006),
                    Some((st, _)) if st == "PENDING" => bad("Quote is pending", 20005),
                    Some((_, a)) => {
                        if let Some(e) = inputs_check(m, &ins).or_else(|| outputs_check(m, &os)) {
                            e
                        } else if os.iter().any(|o| m.signed.contains_key(&o.blinded_secret.to_hex())) {
                            bad("Blinded Message is already signed", 10002)
                        } else if sum(&ins) < a + 2 {
                            bad("Insufficient inputs", 11002)
                        } else {
                            let ys: Vec<String> = ins.iter().map(|p| p.y().unwrap().to_hex()).collect();
                            for y in &ys {
                                m.pending.insert(y.clone());
                            }
                            let mt = m.melts.get_mut(&q).unwrap();
                            mt.ys = ys;
                            mt.sum_in = sum(&ins);
                            mt.outs = os;
                            mt.state = "PENDING".into();
                            (0, vec![]) // settled below
                        }
                    }
                }
            }
            other => panic!("unexpected request {other:?}"),
        };
        if who == "a" {
            for y in untold {
                self.told_pending.remove(&y);
            }
            self.told_pending.extend(told);
        }
        if let Some(v) = reused {
            if who == "a" && !self.second {
                self.violations.push(format!("C1 counter reuse: {v}"));
            }
        }
        if r.0 != 0 {
            return r;
        }
        // A melt that went through: paid now, under way, or failed.
        let q = b["quote"].as_str().unwrap_or_default().to_string();
        match outcome {
            0..=5 => self.pay_melt(base, &q),
            6 => {
                let take = self.rng.chance(500);
                self.prove_melt(base, &q, take)
            }
            7..=8 => {}
            _ => self.fail_melt(base, &q),
        }
        let mt = &self.mints[base].melts[&q];
        okj(json!({ "quote": q, "amount": mt.amount, "fee_reserve": 2, "state": mt.state, "expiry": null, "request": mt.invoice, "change": mt.change, "payment_preimage": if mt.hidden { None } else { mt.preimage.clone() } }))
    }

    /// A hostile mint's answer: forged, stripped, extra or garbled.
    fn hostile(&mut self, path: &str, out: Vec<u8>) -> Vec<u8> {
        let Ok(mut v) = serde_json::from_slice::<Value>(&out) else { return out };
        if path == "/v1/checkstate" {
            // Partial, empty, or garbled: decides nothing (never a lie about SPENT/UNSPENT,
            // which no wallet can tell from the truth).
            match self.rng.below(3) {
                0 => {
                    if let Some(a) = v["states"].as_array_mut() {
                        a.pop();
                    }
                }
                1 => v["states"] = json!([]),
                _ => return b"{\"oops\":".to_vec(),
            }
            return v.to_string().into_bytes();
        }
        let field = if v["signatures"].is_array() { "signatures" } else if v["change"].as_array().is_some_and(|a| !a.is_empty()) { "change" } else { "" };
        match (self.rng.below(4), field) {
            (_, "") if path.starts_with("/v1/keys") => {
                if let Some(ks) = v["keysets"].as_array_mut().and_then(|a| a.first_mut()) {
                    ks["keys"]["1"] = json!(G);
                }
            }
            (_, "") => return b"{\"oops\":".to_vec(),
            (0, f) => {
                if let Some(s) = v[f].as_array_mut().and_then(|a| a.first_mut()) {
                    s["C_"] = json!(G);
                }
            }
            (1, f) => {
                for s in v[f].as_array_mut().into_iter().flatten() {
                    s.as_object_mut().map(|o| o.remove("dleq"));
                }
            }
            (2, f) => {
                if let Some(a) = v[f].as_array_mut() {
                    if let Some(x) = a.first().cloned() {
                        a.push(x);
                    }
                }
            }
            _ => return b"{\"oops\":".to_vec(),
        }
        v.to_string().into_bytes()
    }
}

/// Melts under way at the mint: PENDING, or proven paid (F16) with the coins still held.
fn open_melts(wd: &World) -> Vec<(&'static str, String)> {
    [M1, M2]
        .into_iter()
        .flat_map(|m| wd.mints[m].melts.iter().filter(|(_, x)| x.state == "PENDING" || (x.preimage.is_some() && x.state != "PAID" && x.ys.iter().any(|y| wd.mints[m].pending.contains(y)))).map(move |(q, _)| (m, q.clone())).collect::<Vec<_>>())
        .collect()
}

struct Net {
    w: Arc<Mutex<World>>,
    who: &'static str,
}

impl Http for Net {
    fn send(&self, method: &str, url: &str, body: Option<&[u8]>, _i: &str) -> Result<(u16, Vec<u8>), String> {
        let mut w = self.w.lock().unwrap();
        if w.crashed.contains(self.who) {
            return Err("the wallet is down".into());
        }
        let base = [M1, M2, COPY, NO9, COLL].into_iter().find(|b| url.starts_with(b)).unwrap_or_else(|| panic!("unknown mint {url}"));
        let path = &url[base.len()..];
        let b: Value = body.and_then(|b| serde_json::from_slice(b).ok()).unwrap_or(Value::Null);
        let (faults, heat) = (w.faults, w.heat);
        // The request never arrives, maybe because the wallet crashed right after writing
        // down what it was about to ask (the other side of the persist/await boundary).
        if faults && w.rng.chance(40 * heat) {
            w.stats[0] += 1;
            if method == "POST" && w.rng.chance(200) {
                w.stats[2] += 1;
                w.crashed.insert(self.who);
                return Err("the wallet is down".into());
            }
            return match w.rng.below(3) {
                0 => Err("timed out".into()),
                1 => Ok((503, b"service unavailable".to_vec())),
                _ => Ok((429, json!({ "detail": "rate limited" }).to_string().into_bytes())),
            };
        }
        let (st, out) = w.serve(self.who, base, method, path, &b);
        if faults && method == "POST" && w.rng.chance(50 * heat) {
            // The mint acted; the answer is lost, maybe with the wallet crashing.
            w.stats[1] += 1;
            if w.rng.chance(300) {
                w.stats[2] += 1;
                w.crashed.insert(self.who);
            }
            return Err("connection reset".into());
        }
        let hostile = ["/v1/swap", "/v1/mint/bolt11", "/v1/melt/bolt11", "/v1/restore", "/v1/keys", "/v1/melt/quote/bolt11/", "/v1/checkstate"].iter().any(|p| path.starts_with(p));
        if faults && st == 200 && hostile && w.rng.chance(25 * heat) {
            w.stats[3] += 1;
            return Ok((st, w.hostile(path, out)));
        }
        Ok((st, out))
    }
}

/// The harness's own view of a device.
struct Dev {
    w: Wallet,
    file: PathBuf,
    net: Arc<Net>,
}

impl Dev {
    fn open(file: PathBuf, net: Arc<Net>) -> Dev {
        let w = Wallet::open(file.clone(), net.clone(), net.clone(), Arc::new(|_: &str| {})).unwrap();
        Dev { w, file, net }
    }
    fn reopen(&mut self) {
        self.net.w.lock().unwrap().crashed.remove(self.net.who);
        self.w = Wallet::open(self.file.clone(), self.net.clone(), self.net.clone(), Arc::new(|_: &str| {})).unwrap();
    }
}

struct Run {
    world: Arc<Mutex<World>>,
    rng: Rng,
    a: Dev,
    b: Option<Dev>,
    words: String,
    dir: tempfile::TempDir,
    /// Tokens the user sent, in order.
    sent: Vec<(String, String)>,
    /// Tokens the app was given (spend), in order.
    spent: Vec<String>,
    grant: Option<String>,
    log: Vec<String>,
    verbose: bool,
    /// Permille: how often a step that may bring a second device (or an old copy) does.
    two: u64,
    /// The coins in the balance before the current step (A8: a coin answered PENDING is never
    /// newly credited).
    before: HashSet<String>,
}

fn proofs_of(token: &str, wd: &World) -> Vec<Proof> {
    let kss: Vec<KeySetInfo> = wd.mints.values().flat_map(|m| m.kss.iter()).map(|k| serde_json::from_value(json!({ "id": k.id, "unit": "sat", "active": k.active, "input_fee_ppk": 0 })).unwrap()).collect();
    Token::from_str(token).unwrap().proofs(&kss).unwrap_or_default()
}

impl Run {
    fn new(seed: u64, verbose: bool) -> Run {
        Run::with(seed, verbose, 300)
    }

    fn with(seed: u64, verbose: bool, two: u64) -> Run {
        let mut mints = BTreeMap::new();
        for m in [M1, M2] {
            mints.insert(m, Mt { kss: vec![keyset(seed, m, 0)], ..Default::default() });
        }
        let world = Arc::new(Mutex::new(World { rng: Rng(seed ^ 0xF00D), seed, mints, faults: false, crashed: HashSet::new(), second: false, violations: vec![], n: 0, stats: [0; 4], heat: 1 + seed % 3, told_pending: HashSet::new(), proven_invoices: HashSet::new() }));
        let dir = tempfile::tempdir().unwrap();
        let a = Dev::open(dir.path().join("a.json"), Arc::new(Net { w: world.clone(), who: "a" }));
        let ent = sha2::Sha256::digest(format!("phrase/{seed}").as_bytes());
        let words = bip39::Mnemonic::from_entropy_in(bip39::Language::English, &ent[..16]).unwrap().to_string();
        let _ = a.w.restore_from_phrase(&words, &[M1.to_string()], true);
        a.w.add_mint(M1, Route::Tor).unwrap();
        let (op, _) = a.w.prepare_mint(M1, "bolt11", "sat", 500, USER).unwrap();
        Run { world: world.clone(), rng: Rng(0), a, b: None, words: String::new(), dir: tempfile::tempdir().unwrap(), sent: vec![], spent: vec![], grant: None, log: vec![], verbose, two, before: HashSet::new() }.topup(&op, true);
        let a = Dev::open(dir.path().join("a.json"), Arc::new(Net { w: world.clone(), who: "a" }));
        Run { world, rng: Rng(seed), a, b: None, words, dir, sent: vec![], spent: vec![], grant: None, log: vec![], verbose, two, before: HashSet::new() }
    }

    fn note(&mut self, s: String) {
        if self.verbose {
            eprintln!("  {s}");
        }
        self.log.push(s);
    }

    fn mint_of(&mut self) -> &'static str {
        let have: Vec<&'static str> = [M1, M2].into_iter().filter(|m| self.a.w.read(|s| s.mints.contains_key(*m))).collect();
        if have.is_empty() {
            return M1;
        }
        have[self.rng.below(have.len() as u64) as usize]
    }

    fn quote_state(&self, mint: &str, q: &str) -> Option<String> {
        self.world.lock().unwrap().mints.get(mint).and_then(|m| m.quotes.get(q)).map(|x| x.1.clone())
    }

    /// Runs an operation unless it's a top-up nobody paid (that waits, visibly).
    fn run_op(&self, id: &str) -> String {
        let unpaid = self.a.w.read(|s| s.ops.iter().find(|o| o.id == id).cloned()).and_then(|o| match &o.kind {
            OpKind::Mint { quote: Some(q), .. } => Some(self.quote_state(&o.mint, q).is_none_or(|st| st == "UNPAID")),
            // No invoice yet: asked for (run would wait for a payment nobody makes).
            OpKind::Mint { quote: None, .. } => Some(self.a.w.mint_invoice(id).is_ok() || true),
            _ => None,
        });
        if unpaid == Some(true) {
            return "unpaid".into();
        }
        match self.a.w.run(id) {
            Ok(v) => format!("ok {}", v["state"]),
            Err(e) => format!("err {e}"),
        }
    }

    fn request_of(&self, op: &str) -> Option<String> {
        self.a.w.read(|s| s.ops.iter().find(|o| o.id == op).and_then(|o| match &o.kind {
            OpKind::Mint { request, .. } => request.clone(),
            _ => None,
        }))
    }

    /// A top-up's invoice (asked for if not yet), paid if `pay`, then run.
    fn topup(&self, op: &str, pay: bool) -> String {
        if self.request_of(op).is_none() {
            let _ = self.a.w.mint_invoice(op);
        }
        if pay {
            if let Some(req) = self.request_of(op) {
                self.world.lock().unwrap().invoice_paid(&req);
            }
        }
        self.run_op(op)
    }

    fn step(&mut self) {
        self.before = self.a.w.read(|s| s.mints.values().flat_map(|e| e.proofs.iter().filter_map(|p| p.y().ok()).map(|y| y.to_hex())).collect());
        let mint = self.mint_of();
        let r = self.rng.below(100);
        let amt = 1 + self.rng.below(if r < 50 { 64 } else { 300 });
        let w = &self.a.w;
        let out: String = match r {
            0..=14 => {
                // Top-up: paid by someone most of the time.
                match w.prepare_mint(mint, "bolt11", "sat", amt, USER) {
                    Ok((op, _)) => {
                        let pay = self.rng.chance(800);
                        format!("topup {mint} {amt}: {}", self.topup(&op, pay))
                    }
                    Err(e) => format!("topup {mint} {amt}: prepare err {e}"),
                }
            }
            15..=19 => {
                // Someone pays an invoice left unpaid.
                let ops: Vec<(String, String, String)> = w.read(|s| s.ops.iter().filter_map(|o| match &o.kind {
                    OpKind::Mint { request: Some(r), .. } => Some((o.id.clone(), o.mint.clone(), r.clone())),
                    _ => None,
                }).collect());
                if ops.is_empty() {
                    return;
                }
                let (id, m, req) = ops[self.rng.below(ops.len() as u64) as usize].clone();
                self.world.lock().unwrap().invoice_paid(&req);
                format!("pay invoice {m}: {}", self.run_op(&id))
            }
            20..=29 => match w.send(mint, "sat", amt) {
                Ok(v) => {
                    let t = v["token"].as_str().unwrap_or_default().to_string();
                    if !t.is_empty() {
                        self.sent.push((mint.to_string(), t));
                    }
                    format!("send {mint} {amt}: ok")
                }
                Err(e) => format!("send {mint} {amt}: err {e}"),
            },
            30..=35 => {
                // A sent token: the recipient redeems it, or it comes back to us.
                if self.sent.is_empty() {
                    return;
                }
                let (m, t) = self.sent.remove(self.rng.below(self.sent.len() as u64) as usize);
                if self.rng.chance(500) {
                    let mut wd = self.world.lock().unwrap();
                    let ps = proofs_of(&t, &wd);
                    wd.redeem(&m, &ps);
                    format!("sent token redeemed elsewhere at {m}")
                } else {
                    match w.receive(&t, USER, false, "receive", None, None) {
                        Ok(op) => format!("receive own token {m}: {}", self.run_op(&op)),
                        Err(e) => format!("receive own token {m}: err {e}"),
                    }
                }
            }
            36..=43 => {
                // A token from outside: good, forged or already spent; by the user or an app.
                let kind = self.rng.below(4);
                let target = if self.rng.chance(150) { M2 } else { mint };
                let t = self.world.lock().unwrap().outside_token(target, amt.min(64), kind == 1);
                if kind == 2 {
                    let mut wd = self.world.lock().unwrap();
                    let ps = proofs_of(&t, &wd);
                    wd.redeem(target, &ps);
                }
                let who = if self.rng.chance(500) { USER } else { APP };
                let auto = who == USER && target == M2;
                match w.receive(&t, who, auto, "receive", None, None) {
                    Ok(op) => format!("outside token k{kind} {target} by {who}: {}", self.run_op(&op)),
                    Err(e) => format!("outside token k{kind} {target} by {who}: err {e}"),
                }
            }
            44..=53 => {
                let inv = format!("lnfz{amt}nx{}", self.rng.next() % 1_000_000);
                match w.prepare_melt(mint, "sat", &inv, amt + 50, None) {
                    Ok((op, _)) => format!("melt {mint} {amt}: {}", self.run_op(&op)),
                    Err(e) => format!("melt {mint} {amt}: prepare err {e}"),
                }
            }
            54..=58 => {
                let to = if mint == M1 { M2 } else { M1 };
                if !w.read(|s| s.mints.contains_key(to)) {
                    let _ = w.add_mint(to, Route::Tor);
                }
                match w.prepare_move(mint, to, "sat", amt.min(100)) {
                    Ok((melt, _, _)) => format!("move {mint}->{to}: {}", self.run_op(&melt)),
                    Err(e) => format!("move {mint}->{to}: err {e}"),
                }
            }
            59..=63 => {
                // An app's allowance: spend, then settle, reclaim, or pass it on.
                if self.grant.is_none() {
                    if let Ok(g) = w.request_grant(APP, M1, "sat", 400, "day", "fuzz") {
                        let _ = w.decide_grant(&g.id, GrantState::Active);
                        self.grant = Some(g.id);
                    }
                }
                let Some(g) = self.grant.clone() else { return };
                match w.spend(APP, &g, amt.min(40)) {
                    Ok(v) => {
                        let t = v["token"].as_str().unwrap_or_default().to_string();
                        self.spent.push(t);
                        format!("app spend {}: ok", amt.min(40))
                    }
                    Err(e) => format!("app spend: err {e}"),
                }
            }
            64..=68 => {
                if self.spent.is_empty() {
                    return;
                }
                let t = self.spent.remove(0);
                match self.rng.below(3) {
                    0 => match w.reclaim(APP, &t) {
                        Ok(op) => format!("app reclaim: {}", self.run_op(&op)),
                        Err(e) => format!("app reclaim: err {e}"),
                    },
                    1 => {
                        let m = Token::from_str(&t).ok().and_then(|x| x.mint_url().ok()).map(|u| u.to_string()).unwrap_or_default();
                        let mut wd = self.world.lock().unwrap();
                        let ps = proofs_of(&t, &wd);
                        wd.redeem(m.trim_end_matches('/'), &ps);
                        drop(wd);
                        format!("app passed its token on: settle {:?}", w.settle(APP, &t, "").map(|_| ()))
                    }
                    _ => {
                        // Settles with a forged "change" token.
                        let ch = self.world.lock().unwrap().outside_token(M1, 3, true);
                        match w.settle(APP, &t, &ch) {
                            Ok(Some(op)) => format!("app settle with forged change: {}", self.run_op(&op)),
                            r => format!("app settle with forged change: {r:?}"),
                        }
                    }
                }
            }
            69..=72 => {
                // Whatever waits is run again (as the 120 s loop does).
                let ids: Vec<String> = w.read(|s| s.ops.iter().map(|o| o.id.clone()).collect());
                let mut v = vec![];
                for id in ids {
                    v.push(self.run_op(&id));
                }
                w.expire_quotes();
                w.check_held();
                format!("retry all: {v:?}")
            }
            73..=75 => {
                // The mint decides about payments under way.
                let mut wd = self.world.lock().unwrap();
                let todo = open_melts(&wd);
                let mut n = 0;
                for (m, q) in todo {
                    match wd.rng.below(4) {
                        0 => wd.pay_melt(m, &q),
                        1 => wd.fail_melt(m, &q),
                        2 => {
                            let take = wd.rng.chance(500);
                            wd.prove_melt(m, &q, take)
                        }
                        _ => continue,
                    }
                    n += 1;
                }
                // A proof the wallet has seen is sometimes no longer shown (0.2.8 audit, #1).
                let seen: Vec<(String, String)> = w.read(|s| s.ops.iter().filter_map(|o| if let OpKind::Melt { quote, proof: Some(_), .. } = &o.kind { Some((o.mint.clone(), quote.clone())) } else { None }).collect());
                let mut hid = 0;
                for (m, q) in seen {
                    if wd.rng.chance(800) {
                        // Half the time the mint also lets go of the coins (CDK's F16 case): a
                        // wallet that forgot the proof would take them back.
                        let release = wd.rng.chance(500);
                        if let Some(mt) = wd.mints.get_mut(m.as_str()) {
                            let ys = match mt.melts.get_mut(&q) {
                                Some(x) if x.preimage.is_some() && !x.hidden && x.state != "PAID" => {
                                    x.hidden = true;
                                    hid += 1;
                                    if release { x.ys.clone() } else { vec![] }
                                }
                                _ => vec![],
                            };
                            for y in ys {
                                mt.pending.remove(&y);
                            }
                        }
                    }
                }
                let finish = wd.rng.chance(200);
                drop(wd);
                // The user's way out of a proven payment the mint never calls done.
                let fin = if finish {
                    let id = w.read(|s| s.ops.iter().find(|o| matches!(&o.kind, OpKind::Melt { proof: Some(_), by_hand: None, .. })).map(|o| o.id.clone()));
                    id.map(|id| {
                        // The user waited long enough (F4) half the time. The payment stays,
                        // holding its coins and blank outputs: later change, a restore and the
                        // gap budget all still see them (0.2.9 audit, F2/F3).
                        let aged = self.world.lock().unwrap().rng.chance(500);
                        if aged {
                            let _ = w.change(|s| {
                                if let Some(OpKind::Melt { proven_at, .. }) = s.ops.iter_mut().find(|o| o.id == id).map(|o| &mut o.kind) {
                                    *proven_at = Some(1);
                                }
                                Ok(())
                            });
                        }
                        let r = w.finish_proven(&id).map(|v| v["state"].clone());
                        // Sometimes the mint goes right after, comes back and the phrase is
                        // restored there (0.2.10 audit): what the payment held stays reserved.
                        let again = if r.is_ok() && self.rng.chance(300) {
                            let mint = w.read(|s| s.ops.iter().find(|o| o.id == id).map(|o| o.mint.clone()));
                            mint.map(|m| {
                                let rm = w.remove_mint(&m, false).map(|_| ());
                                let add = w.add_mint(&m, Route::Tor).map(|_| ());
                                let rs = w.restore_from_phrase(&self.words, &[m.clone()], true).map(|_| ());
                                format!(", removed {m}: {rm:?}, added: {add:?}, restored: {rs:?}")
                            })
                        } else {
                            None
                        };
                        format!(", finished {id} by hand (aged {aged}): {r:?}{}", again.unwrap_or_default())
                    })
                } else {
                    None
                };
                format!("mint settled {n} pending payments, hid {hid} proofs{}", fin.unwrap_or_default())
            }
            76..=77 => {
                // Keyset rotation.
                let mut wd = self.world.lock().unwrap();
                let seed = wd.seed;
                let mt = wd.mints.get_mut(mint).unwrap();
                mt.kss.iter_mut().for_each(|k| k.active = false);
                let n = mt.kss.len() as u64;
                mt.kss.push(keyset(seed, mint, n));
                drop(wd);
                let _ = w.change(|s| {
                    if let Some(e) = s.mints.get_mut(mint) {
                        e.keysets_at = 0;
                    }
                    Ok(())
                });
                format!("rotate {mint}")
            }
            78..=80 => {
                self.a.reopen();
                "reopen".into()
            }
            81..=82 => {
                let force = self.rng.chance(300);
                format!("restore here (force {force}): {:?}", w.restore_from_phrase(&self.words, &[M1.to_string(), M2.to_string()], force).map(|_| ()))
            }
            83..=84 => format!("skip ahead {mint}: {:?}", w.skip_ahead(mint).map(|_| ())),
            85..=86 => format!("remove {mint}: {:?}", w.remove_mint(mint, false)),
            87..=88 => {
                let m = [M2, COPY, NO9, COLL][self.rng.below(4) as usize];
                let r = w.add_mint(m, Route::Tor);
                if m != M2 && r.is_ok() {
                    self.world.lock().unwrap().violations.push(format!("{m} was added"));
                }
                format!("add {m}: {:?}", r.map(|_| ()))
            }
            89 if self.rng.chance(500) => {
                // The wallet's file put back from an old copy: its counters are behind what the
                // mint signed, as with a second device (decision 4).
                if !self.rng.chance(self.two) {
                    return;
                }
                let back = 1 + self.rng.below(30) as u32;
                self.world.lock().unwrap().second = true;
                let _ = w.change(|s| {
                    s.counters.values_mut().for_each(|c| *c = c.saturating_sub(back));
                    Ok(())
                });
                format!("counters put back by {back}")
            }
            89 => {
                // A second device on the same phrase (unsupported, decision 4): from here the
                // wallet must notice and say so, not lose coins of its own.
                if self.b.is_none() && self.rng.chance(self.two) {
                    let b = Dev::open(self.dir.path().join("b.json"), Arc::new(Net { w: self.world.clone(), who: "b" }));
                    let _ = b.w.restore_from_phrase(&self.words, &[M1.to_string()], true);
                    self.b = Some(b);
                }
                let Some(b) = &self.b else { return };
                if !b.w.read(|s| s.mints.contains_key(M1)) {
                    let _ = b.w.add_mint(M1, Route::Tor);
                }
                self.world.lock().unwrap().second = true;
                let r = b.w.prepare_mint(M1, "bolt11", "sat", amt, USER).map(|(op, _)| {
                    let req = b.w.read(|s| s.ops.iter().find(|o| o.id == op).and_then(|o| match &o.kind {
                        OpKind::Mint { request, .. } => request.clone(),
                        _ => None,
                    }));
                    if let Some(req) = req {
                        self.world.lock().unwrap().invoice_paid(&req);
                    }
                    b.w.run(&op).map(|_| ())
                });
                format!("second device top-up: {r:?}")
            }
            _ => {
                w.check_held();
                "check held".into()
            }
        };
        self.note(out);
        if self.world.lock().unwrap().crashed.contains("a") {
            self.a.reopen();
            self.note("crash: reopened".into());
        }
        if let Some(b) = &mut self.b {
            if self.world.lock().unwrap().crashed.contains("b") {
                b.reopen();
            }
        }
    }

    /// After every step: no counter reuse, no coin held twice or spent, balances add up.
    fn check(&self) -> Result<(), String> {
        let wd = self.world.lock().unwrap();
        if let Some(v) = wd.violations.first() {
            return Err(v.clone());
        }
        let second = wd.second;
        self.a.w.read(|s| {
            let mut seen = HashSet::new();
            for (url, e) in &s.mints {
                let mt = wd.mints.get(url.as_str()).ok_or(format!("unknown mint {url} kept"))?;
                let ins = s.ops.iter().filter(|o| &o.mint == url).flat_map(|o| match &o.kind {
                    OpKind::Swap { inputs, .. } | OpKind::Melt { inputs, .. } => inputs.clone(),
                    _ => vec![],
                });
                for p in e.proofs.iter().cloned().chain(e.held.iter().cloned()).chain(ins) {
                    if !seen.insert(p.secret.to_string()) {
                        return Err(format!("A2 double credit: coin {} held twice at {url}", p.secret));
                    }
                }
                let proven: HashSet<&String> = mt.melts.values().filter(|x| x.preimage.is_some()).flat_map(|x| x.ys.iter()).collect();
                for p in &e.proofs {
                    let y = p.y().unwrap().to_hex();
                    if proven.contains(&y) {
                        return Err(format!("F16 a coin of a payment the mint proved paid came back into the balance at {url}"));
                    }
                    if wd.told_pending.contains(&y) && !self.before.contains(&y) {
                        return Err(format!("A8 a coin the mint just answered PENDING was credited at {url}"));
                    }
                    if !mt.valid(p) {
                        return Err(format!("A3 a coin the mint never signed is in the balance at {url}"));
                    }
                    let y = p.y().unwrap().to_hex();
                    if !second && (mt.spent.contains(&y) || mt.pending.contains(&y)) {
                        return Err(format!("A3 a spent coin ({}) is in the balance at {url}", u64::from(p.amount)));
                    }
                }
                if e.elsewhere && !second {
                    let at = MARKED_AT.with(|m| m.borrow().lines().filter(|l| l.contains("logos_cashu_wallet::wallet::") && !l.contains("mark_elsewhere")).take(6).collect::<Vec<_>>().join(" <- "));
                    return Err(format!("C4 {url} marked \"phrase used elsewhere\" with one device (marked in {at})"));
                }
                let bal: u64 = Wallet::balances(e).values().sum();
                if bal != sum(&e.proofs) {
                    return Err(format!("balance {bal} != coins {} at {url}", sum(&e.proofs)));
                }
            }
            Ok(())
        })
    }

    /// The end of a sequence: everything settles or waits visibly, and a fresh device restoring
    /// the phrase finds every coin held.
    fn finish(&mut self) -> Result<(), String> {
        self.world.lock().unwrap().faults = false;
        if self.world.lock().unwrap().crashed.contains("a") {
            self.a.reopen();
        }
        for _ in 0..3 {
            // The mint pays whatever is under way (a payment the wallet asks again may go
            // pending again).
            {
                let mut wd = self.world.lock().unwrap();
                let todo = open_melts(&wd);
                for (m, q) in todo {
                    // A proven payment keeps the state the mint gave it (F16); its coins go.
                    let st = wd.mints[m].melts[&q].state.clone();
                    wd.pay_melt(m, &q);
                    if wd.mints[m].melts[&q].preimage.is_some() && st != "PENDING" {
                        wd.mints.get_mut(m).unwrap().melts.get_mut(&q).unwrap().state = st;
                    }
                }
            }
            let ids: Vec<String> = self.a.w.read(|s| s.ops.iter().map(|o| o.id.clone()).collect());
            for id in ids {
                let r = self.run_op(&id);
                self.note(format!("settle {id}: {r}"));
            }
            self.a.w.check_held();
        }
        self.check()?;
        // L-liveness: what's left waits visibly: an unpaid invoice, or a mint marked
        // "phrase used elsewhere".
        let left: Vec<(Op, bool)> = self.a.w.read(|s| s.ops.iter().map(|o| (o.clone(), s.mints.get(&o.mint).is_some_and(|e| e.elsewhere))).collect());
        for (o, elsewhere) in left {
            let waits = match &o.kind {
                OpKind::Mint { quote: Some(q), .. } => self.quote_state(&o.mint, q).is_none_or(|st| st == "UNPAID"),
                // Proven paid while the mint let go of the coins (F16): held, visibly, as CDK does.
                OpKind::Melt { quote, .. } => self.world.lock().unwrap().mints.get(o.mint.as_str()).and_then(|m| m.melts.get(quote)).is_some_and(|x| x.preimage.is_some() && x.state != "PAID"),
                _ => false,
            };
            if !waits && !elsewhere {
                let kind = format!("{:?}", o.kind);
                return Err(format!("L stuck operation {} at {}: {:?}", &kind[..kind.len().min(60)], o.mint, o.error));
            }
        }
        let held = self.a.w.read(|s| s.mints.values().map(|e| e.held.len()).sum::<usize>());
        if held > 0 {
            return Err(format!("R held coins never settled: {held}"));
        }
        // F16: an invoice a proven melt paid (a move's) is never dropped unissued.
        {
            let wd = self.world.lock().unwrap();
            for m in [M1, M2] {
                if !self.a.w.read(|s| s.mints.contains_key(m)) {
                    continue;
                }
                for (q, (_, st, req)) in &wd.mints[m].quotes {
                    let ours = self.a.w.read(|s| s.ops.iter().any(|o| matches!(&o.kind, OpKind::Mint { quote: Some(x), .. } if x == q)));
                    if st == "PAID" && wd.proven_invoices.contains(req) && !ours {
                        return Err(format!("F16 a move invoice paid by a proven melt was dropped unissued at {m}"));
                    }
                }
            }
        }
        let second = self.world.lock().unwrap().second;
        // R1: a fresh device restoring the phrase finds every coin this one holds.
        // With a second device or a rolled-back file (decision 4: unsupported) the checks hold in
        // a weaker form: R1 for coins at mints not marked "phrase used elsewhere" that the mint
        // holds as unspent; A1 for coins the second device doesn't account for either.
        let c = Dev::open(self.dir.path().join("c.json"), Arc::new(Net { w: self.world.clone(), who: "c" }));
        let mints: Vec<String> = self.a.w.read(|s| s.mints.keys().cloned().collect());
        if mints.is_empty() {
            return Ok(());
        }
        c.w.restore_from_phrase(&self.words, &mints, false).map_err(|e| format!("restore failed: {e}"))?;
        let found: HashSet<String> = c.w.read(|s| s.mints.values().flat_map(|e| e.proofs.iter().map(|p| p.secret.to_string())).collect());
        let unspent = |url: &str, p: &Proof| -> bool {
            let wd = self.world.lock().unwrap();
            let y = p.y().unwrap().to_hex();
            wd.mints.get(url).is_some_and(|m| !m.spent.contains(&y) && !m.pending.contains(&y))
        };
        let missing: Vec<u64> = self
            .a
            .w
            .read(|s| s.mints.iter().filter(|(_, e)| !(second && e.elsewhere)).flat_map(|(u, e)| e.proofs.iter().map(move |p| (u.clone(), p.clone()))).collect::<Vec<_>>())
            .into_iter()
            .filter(|(u, p)| !found.contains(&p.secret.to_string()) && (!second || unspent(u, p)))
            .map(|(_, p)| u64::from(p.amount))
            .collect();
        if !missing.is_empty() {
            return Err(format!("R1 a fresh restore misses coins worth {:?}", missing));
        }
        // A1: nothing of the wallet's own is lost: every unspent coin of the phrase is held, or
        // is out in a token (sent, given to an app, settled without change).
        let known_by = |w: &Wallet| -> HashSet<String> {
            w.read(|s| {
                s.mints
                    .values()
                    .flat_map(|e| e.proofs.iter().chain(e.held.iter()).map(|p| p.secret.to_string()).chain(e.pending.values().flat_map(|p| p.secrets.clone())).chain(e.gone.iter().flat_map(|g| g.secrets.clone())))
                    .chain(s.ops.iter().flat_map(|o| match &o.kind {
                        // Coins an operation still holds are accounted for (a proven payment whose
                        // coins the mint let go of waits with them, F16). A payment finished by
                        // hand also brings in change signed on its blank outputs (0.2.9 audit, F2).
                        OpKind::Melt { inputs, by_hand: Some(_), .. } => inputs.iter().map(|p| p.secret.to_string()).chain(o.outputs.iter().map(|x| x.secret.clone())).collect(),
                        OpKind::Swap { inputs, .. } | OpKind::Melt { inputs, .. } => inputs.iter().map(|p| p.secret.to_string()).collect(),
                        _ => vec![],
                    }))
                    // Coins a removed mint's hand-finished payments paid with (0.2.10 audit).
                    .chain(s.reserved.secrets.iter().cloned())
                    .collect()
            })
        };
        let mut known = known_by(&self.a.w);
        if let Some(b) = &self.b {
            known.extend(known_by(&b.w));
        }
        let lost: Vec<u64> = c.w.read(|s| s.mints.values().flat_map(|e| e.proofs.iter()).filter(|p| !known.contains(&p.secret.to_string())).map(|p| u64::from(p.amount)).collect());
        if !lost.is_empty() {
            return Err(format!("A1 coins of the phrase the wallet lost track of (a restore finds them): {lost:?}"));
        }
        Ok(())
    }
}

/// One sequence: Err(what broke, with the steps that led there); Ok(operations done, faults).
fn sequence(seed: u64, steps: usize, two: u64, verbose: bool) -> Result<(u64, [u64; 4], bool), String> {
    let mut r = Run::with(seed, verbose, two);
    r.world.lock().unwrap().faults = true;
    for i in 0..steps {
        r.step();
        if let Err(e) = r.check() {
            return Err(format!("seed {seed} step {i}: {e}\n  {}", r.log.join("\n  ")));
        }
    }
    r.finish().map_err(|e| format!("seed {seed} end: {e}\n  {}", r.log.join("\n  ")))?;
    let done = r.log.iter().filter(|l| l.contains("ok \"done\"") || l.ends_with(": ok")).count() as u64;
    let wd = r.world.lock().unwrap();
    Ok((done, wd.stats, wd.second))
}

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

#[test]
fn fuzz_wallet_invariants() {
    let steps = env("FUZZ_STEPS", 30) as usize;
    let two = env("FUZZ_TWO", 300);
    if let Ok(one) = std::env::var("FUZZ_ONE") {
        let seed: u64 = one.parse().unwrap();
        match sequence(seed, steps, two, true) {
            Err(e) => panic!("{e}"),
            Ok(r) => eprintln!("seed {seed}: ok {r:?}"),
        }
        return;
    }
    let (n, first) = (env("FUZZ_ITERS", 24), env("FUZZ_SEED", 1));
    let mut failed = vec![];
    let (mut done, mut faults, mut second) = (0, [0u64; 4], 0);
    for seed in first..first + n {
        match sequence(seed, steps, two, false) {
            Ok((d, f, two)) => {
                done += d;
                (0..4).for_each(|i| faults[i] += f[i]);
                second += two as u64;
            }
            Err(e) => {
                eprintln!("FUZZ FAIL {e}\n");
                failed.push(seed);
            }
        }
    }
    eprintln!("fuzz: {n} sequences x {steps} steps from seed {first}: {done} operations done; faults: {} requests lost, {} answers lost, {} crashes, {} hostile answers; {second} sequences with a second device; failing seeds {failed:?}", faults[0], faults[1], faults[2], faults[3]);
    assert!(failed.is_empty(), "failing seeds: {failed:?} (replay with FUZZ_ONE=<seed>)");
}

/// Seeds that once failed, replayed every run: (seed, steps, FUZZ_TWO).
/// - 9, 20: harness: a payment asked again went pending again and was left under way at the
///   end; a hostile answer to a quote check.
/// - 6, 57 (FUZZ_TWO=1000, 60 steps): a token spent elsewhere whose outputs the mint had signed
///   for another request (counters behind, as with a second device) waited forever: "the mint
///   signed something we did not ask for". Now the mint is marked and the token dropped.
#[test]
fn fuzz_seeds_that_failed() {
    for (seed, steps, two) in [(9, 30, 300), (20, 30, 300), (6, 60, 1000), (57, 60, 1000)] {
        if let Err(e) = sequence(seed, steps, two, false) {
            panic!("{e}");
        }
    }
}

/// Found by the live run of p1 against CDK (0.2.7 work): a payment refused because the mint had
/// signed its blank outputs ("Invoice already paid or pending", 20006, not definitive) waited
/// forever and never marked the mint. Now: quote UNPAID + NUT-07 says the coins are unspent, so
/// nothing was paid; NUT-09 says the outputs were signed: the coins come back and the mint is
/// marked "phrase used elsewhere" (decision 4).
#[test]
fn a_melt_past_signed_blank_outputs_marks_the_mint() {
    let r = Run::new(7, false);
    let w = &r.a.w;
    let k = w.read(|s| s.mints[M1].keysets[0].id.to_string());
    let before = w.read(|s| sum(&s.mints[M1].proofs));
    w.change(|s| {
        s.counters.insert(k.clone(), 0);
        Ok(())
    })
    .unwrap();
    let (op, _) = w.prepare_melt(M1, "sat", "lnfz50nx1", 100, None).unwrap();
    let e = w.run(&op).unwrap_err();
    assert!(e.contains("coins are back"), "{e}");
    assert!(w.read(|s| s.ops.is_empty() && s.mints[M1].elsewhere));
    assert_eq!(w.read(|s| sum(&s.mints[M1].proofs)), before);
    w.skip_ahead(M1).unwrap();
    let (op, _) = w.prepare_melt(M1, "sat", "lnfz50nx2", 100, None).unwrap();
    // The mock may leave it pending; then it pays it.
    if w.run(&op).unwrap()["state"] == "pending" {
        let q = r.world.lock().unwrap().mints[M1].melts.iter().find(|(_, m)| m.state == "PENDING").map(|(q, _)| q.clone()).unwrap();
        r.world.lock().unwrap().pay_melt(M1, &q);
        assert_eq!(w.run(&op).unwrap()["state"], "done");
    }
    assert!(w.read(|s| s.ops.is_empty()));
}
