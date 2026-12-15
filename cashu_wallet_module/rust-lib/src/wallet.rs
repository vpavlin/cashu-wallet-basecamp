//! The wallet: coins per mint, operations that survive a crash, and grants.
//!
//! Every call to a mint that could lose its answer (minting, swapping) is written down first,
//! with the blinded outputs it sends. If the answer never arrives, the wallet asks the mint
//! again for those signatures (NUT-09) or checks the coins it sent (NUT-07), so a lost reply
//! never loses coins and never blocks a claim.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use cashu::dhke::{blind_message, construct_proofs};
use cashu::nuts::{BlindSignature, BlindedMessage, CurrencyUnit, Id, KeySetInfo, Keys, MintRequest, Proof, PublicKey, SecretKey, Token};
use cashu::secret::Secret;
use cashu::{Amount, MintUrl};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::grants::{Grant, GrantState, Period, MAX_LIMIT, MAX_REASON};
use crate::http::Http;
use crate::mint::{quote_issued, quote_paid, MintClient};

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn random_id() -> String {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).expect("randomness");
    hex::encode(b)
}

/// The user, as opposed to an app: the wallet's own UI, or a test harness allowed in.
pub const USER: &str = "user";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// Through tor_module: https anywhere, plain http to onion services.
    Tor,
    /// Straight to a mint on this computer or the local network.
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub amount: u64,
    pub unit: String,
    pub app: String,
    pub grant: Option<String>,
    pub at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MintEntry {
    pub url: String,
    pub route: Route,
    pub name: Option<String>,
    pub keysets: Vec<KeySetInfo>,
    /// Checked against their keyset ids when fetched.
    pub keys: BTreeMap<String, Keys>,
    pub proofs: Vec<Proof>,
    /// Coins handed out as a token and not settled yet, by token.
    pub pending: BTreeMap<String, Pending>,
    pub added_at: u64,
}

/// One blinded output we sent, with what we need to turn its signature into a coin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Output {
    pub amount: u64,
    pub keyset: String,
    pub secret: String,
    pub r: String,
    pub b: String,
    /// Goes into the token being made (a send), not back into the wallet.
    #[serde(default)]
    pub send: bool,
    /// A blank output (NUT-08): its amount is whatever the mint gives back.
    #[serde(default)]
    pub blank: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum OpKind {
    Mint {
        method: String,
        /// NUT-20 key the quote is locked to (secret, hex). A copied quote mints nothing.
        lock: String,
        quote: Option<String>,
        request: Option<String>,
        extra: Value,
        expiry: Option<u64>,
    },
    Swap {
        inputs: Vec<Proof>,
        /// receive, change, reclaim or send.
        purpose: String,
        /// For change and reclaim: the pending token this settles.
        settles: Option<String>,
    },
    /// Paying a Lightning invoice with coins (NUT-05). The coins sit here, out of the wallet,
    /// until the mint says the invoice is paid (change comes back) or failed (they return).
    Melt {
        invoice: String,
        quote: String,
        /// The most the mint may keep for routing.
        reserve: u64,
        inputs: Vec<Proof>,
        /// A mint operation at another mint that this pays for (moving sats between mints).
        #[serde(default)]
        pays: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Op {
    pub id: String,
    pub mint: String,
    pub unit: String,
    pub amount: u64,
    pub outputs: Vec<Output>,
    pub kind: OpKind,
    pub app: String,
    pub grant: Option<String>,
    pub created_at: u64,
    /// The last error, kept for the user while the operation waits to be retried.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryItem {
    pub at: u64,
    pub kind: String,
    pub mint: String,
    pub unit: String,
    pub amount: u64,
    pub app: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub version: u32,
    pub mints: BTreeMap<String, MintEntry>,
    pub ops: Vec<Op>,
    pub grants: Vec<Grant>,
    pub history: VecDeque<HistoryItem>,
}

const HISTORY: usize = 300;

/// The same split for everybody: many small coins, so a payment can be close to the price
/// without asking the mint for change, and says little about the wallet.
pub fn split(total: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut left = total;
    while left > 0 && out.len() <= 400 {
        let before = left;
        for d in [1u64, 2, 4, 8, 16, 32, 64] {
            if left >= d {
                out.push(d);
                left -= d;
            }
        }
        if left == before {
            break;
        }
    }
    if left > 0 {
        out.extend(binary(left));
    }
    out.sort_unstable();
    out
}

/// Powers of two: the fewest coins.
pub fn binary(total: u64) -> Vec<u64> {
    (0..64).map(|i| 1u64 << i).filter(|d| total & d != 0).collect()
}

/// Coins worth at least `amount`, overpaying as little as we can without the mint.
pub fn pick(proofs: &[Proof], amount: u64) -> Option<Vec<usize>> {
    let total: u64 = proofs.iter().map(|p| u64::from(p.amount)).sum();
    if total < amount {
        return None;
    }
    let mut idx: Vec<usize> = (0..proofs.len()).collect();
    idx.sort_by(|a, b| u64::from(proofs[*b].amount).cmp(&u64::from(proofs[*a].amount)));
    let mut chosen = Vec::new();
    let mut left = amount;
    for &i in &idx {
        let a = u64::from(proofs[i].amount);
        if a <= left {
            chosen.push(i);
            left -= a;
        }
    }
    if left > 0 {
        let rest: Vec<usize> = idx.iter().rev().copied().filter(|i| !chosen.contains(i)).collect();
        if let Some(&one) = rest.iter().find(|&&i| u64::from(proofs[i].amount) >= left) {
            chosen.push(one);
        } else {
            for i in rest {
                if left == 0 {
                    break;
                }
                chosen.push(i);
                left = left.saturating_sub(u64::from(proofs[i].amount));
            }
        }
    }
    // Drop coins the last one made redundant.
    let mut over = chosen.iter().map(|&i| u64::from(proofs[i].amount)).sum::<u64>() - amount;
    chosen.sort_by(|a, b| u64::from(proofs[*a].amount).cmp(&u64::from(proofs[*b].amount)));
    chosen.retain(|&i| {
        let a = u64::from(proofs[i].amount);
        if a <= over {
            over -= a;
            false
        } else {
            true
        }
    });
    Some(chosen)
}

pub fn sum(proofs: &[Proof]) -> u64 {
    proofs.iter().map(|p| u64::from(p.amount)).sum()
}

/// A mint URL as the wallet keys it: parsed, no trailing slash.
pub fn normalize(url: &str) -> Result<String, String> {
    let u = MintUrl::from_str(url.trim()).map_err(|e| format!("mint URL: {e}"))?;
    Ok(u.to_string().trim_end_matches('/').to_string())
}

/// How many mints an app may offer the user to pick from.
pub const MAX_CHOICES: usize = 16;

/// A route that fits the URL: Tor reaches https anywhere and plain http only at an onion.
pub fn check_route(url: &str, route: Route) -> Result<(), String> {
    match route {
        Route::Tor => {
            let host = url.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("");
            if url.starts_with("https://") || (url.starts_with("http://") && host.ends_with(".onion")) {
                Ok(())
            } else {
                Err("through Tor a mint must be https, or plain http at an onion address".into())
            }
        }
        Route::Direct => crate::http::parse_http_url(url).map(|_| ()),
    }
}

/// Token text: cashuB, without the DLEQ proofs (they carry our blinding factor).
pub fn encode(url: &str, unit: &str, proofs: &[Proof]) -> Result<String, String> {
    let proofs = proofs
        .iter()
        .cloned()
        .map(|mut p| {
            p.dleq = None;
            p
        })
        .collect();
    let mint = MintUrl::from_str(url).map_err(|e| e.to_string())?;
    let unit = CurrencyUnit::from_str(unit).map_err(|e| e.to_string())?;
    Ok(Token::new(mint, proofs, None, unit).to_string())
}

fn fee(keysets: &[KeySetInfo], proofs: &[Proof]) -> u64 {
    let ppk: u64 = proofs.iter().map(|p| keysets.iter().find(|k| k.id == p.keyset_id).map_or(0, |k| k.input_fee_ppk)).sum();
    ppk.div_ceil(1000)
}

pub type Notify = Arc<dyn Fn(&str) + Send + Sync>;

pub struct Wallet {
    file: PathBuf,
    s: Mutex<State>,
    tor: Arc<dyn Http>,
    direct: Arc<dyn Http>,
    notify: Notify,
    /// Mint calls of one mint run one at a time, so two operations never race on its coins.
    busy: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
}

impl Wallet {
    /// Opens the wallet kept in `file` (0600), or a new one.
    pub fn open(file: PathBuf, tor: Arc<dyn Http>, direct: Arc<dyn Http>, notify: Notify) -> Result<Wallet, String> {
        let s = match std::fs::read(&file) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("wallet file {}: {e}", file.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State { version: 1, ..Default::default() },
            Err(e) => return Err(format!("wallet file {}: {e}", file.display())),
        };
        Ok(Wallet { file, s: Mutex::new(s), tor, direct, notify, busy: Mutex::new(BTreeMap::new()) })
    }

    fn save(&self, s: &State) -> Result<(), String> {
        let dir = self.file.parent().ok_or("no wallet directory")?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let tmp = self.file.with_extension("tmp");
        let bytes = serde_json::to_vec(s).map_err(|e| e.to_string())?;
        {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp).map_err(|e| e.to_string())?;
            f.write_all(&bytes).and_then(|_| f.sync_all()).map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, &self.file).map_err(|e| e.to_string())
    }

    /// Changes the state and writes it down before anybody sees the change.
    fn change<R>(&self, f: impl FnOnce(&mut State) -> Result<R, String>) -> Result<R, String> {
        let mut s = self.s.lock().unwrap();
        let mut next = s.clone();
        let r = f(&mut next)?;
        self.save(&next)?;
        *s = next;
        drop(s);
        (self.notify)("changed");
        Ok(r)
    }

    pub fn read<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.s.lock().unwrap())
    }

    fn mint_lock(&self, mint: &str) -> Arc<Mutex<()>> {
        self.busy.lock().unwrap().entry(mint.to_string()).or_default().clone()
    }

    fn http(&self, route: Route) -> &dyn Http {
        match route {
            Route::Tor => self.tor.as_ref(),
            Route::Direct => self.direct.as_ref(),
        }
    }

    fn entry(&self, mint: &str) -> Result<MintEntry, String> {
        self.read(|s| s.mints.get(mint).cloned()).ok_or_else(|| format!("unknown mint {mint}"))
    }

    fn history(s: &mut State, kind: &str, mint: &str, unit: &str, amount: u64, app: &str) {
        s.history.push_front(HistoryItem { at: now_ms(), kind: kind.into(), mint: mint.into(), unit: unit.into(), amount, app: app.into() });
        s.history.truncate(HISTORY);
    }

    // ---- mints ------------------------------------------------------------------------

    /// Adds a mint (or changes how it is reached) and loads its keysets.
    pub fn add_mint(&self, url: &str, route: Route) -> Result<Value, String> {
        let url = normalize(url)?;
        check_route(&url, route)?;
        let c = MintClient::new(self.http(route), &url, &random_id());
        let info = c.info().ok();
        let keysets = c.keysets()?;
        // Shown to the user: plain printable text only (no markup, no control or bidi characters).
        let name = info
            .as_ref()
            .and_then(|i| i["name"].as_str())
            .map(|n| n.chars().filter(|c| !c.is_control() && !matches!(c, '<' | '>' | '&' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')).take(80).collect::<String>())
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
        self.change(|s| {
            let e = s.mints.entry(url.clone()).or_insert_with(|| MintEntry {
                url: url.clone(),
                route,
                name: None,
                keysets: vec![],
                keys: BTreeMap::new(),
                proofs: vec![],
                pending: BTreeMap::new(),
                added_at: now_ms(),
            });
            e.route = route;
            e.name = name.clone();
            e.keysets = keysets.clone();
            Ok(())
        })?;
        Ok(json!({ "mint": url, "name": name, "units": self.units(&url) }))
    }

    /// Forgets a mint. Refused while it still holds coins, unless `force`.
    pub fn remove_mint(&self, url: &str, force: bool) -> Result<(), String> {
        let url = normalize(url)?;
        self.change(|s| {
            let e = s.mints.get(&url).ok_or("unknown mint")?;
            if !force && (!e.proofs.is_empty() || !e.pending.is_empty()) {
                return Err("the mint still holds coins in this wallet".into());
            }
            s.mints.remove(&url);
            s.ops.retain(|o| o.mint != url);
            Ok(())
        })
    }

    fn units(&self, mint: &str) -> Vec<String> {
        self.read(|s| {
            let mut u: Vec<String> = s.mints.get(mint).map(|e| e.keysets.iter().filter(|k| k.active).map(|k| k.unit.to_string()).collect()).unwrap_or_default();
            u.sort();
            u.dedup();
            u
        })
    }

    /// The keysets a mint shows now, and the keys of those we need, each checked against its id.
    fn ensure_keys(&self, mint: &str, need: &[String], isolation: &str) -> Result<(), String> {
        let e = self.entry(mint)?;
        let c = MintClient::new(self.http(e.route), mint, isolation);
        let mut keysets = e.keysets.clone();
        if need.iter().any(|id| !keysets.iter().any(|k| k.id.to_string() == *id)) || keysets.is_empty() {
            keysets = c.keysets()?;
        }
        let mut fetched = BTreeMap::new();
        for id in need {
            if !e.keys.contains_key(id) {
                let ks = c.keys(id)?;
                fetched.insert(id.clone(), ks.keys);
            }
        }
        self.change(|s| {
            let e = s.mints.get_mut(mint).ok_or("unknown mint")?;
            e.keysets = keysets;
            e.keys.extend(fetched);
            Ok(())
        })
    }

    /// The active keyset for `unit` with the lowest fee.
    fn active_keyset(&self, mint: &str, unit: &str, isolation: &str) -> Result<Id, String> {
        let pick_id = |e: &MintEntry| e.keysets.iter().filter(|k| k.active && k.unit.to_string() == unit).min_by_key(|k| k.input_fee_ppk).map(|k| k.id);
        let id = match pick_id(&self.entry(mint)?) {
            Some(id) => id,
            None => {
                self.ensure_keys(mint, &[], isolation)?;
                pick_id(&self.entry(mint)?).ok_or_else(|| format!("the mint has no active keyset for {unit}"))?
            }
        };
        self.ensure_keys(mint, &[id.to_string()], isolation)?;
        Ok(id)
    }

    fn outputs(keyset: Id, amounts: &[u64], send: bool) -> Result<Vec<Output>, String> {
        amounts
            .iter()
            .map(|&a| {
                let secret = Secret::generate();
                let (b, r) = blind_message(&secret.to_bytes(), None).map_err(|e| e.to_string())?;
                Ok(Output { amount: a, keyset: keyset.to_string(), secret: secret.to_string(), r: r.to_secret_hex(), b: b.to_hex(), send, blank: false })
            })
            .collect()
    }

    fn blinded(outputs: &[Output]) -> Result<Vec<BlindedMessage>, String> {
        outputs
            .iter()
            .map(|o| {
                Ok(BlindedMessage::new(
                    Amount::from(o.amount),
                    Id::from_str(&o.keyset).map_err(|e| e.to_string())?,
                    PublicKey::from_hex(&o.b).map_err(|e| e.to_string())?,
                ))
            })
            .collect()
    }

    /// Coins from the mint's signatures on our outputs, in order. Each signature must prove
    /// (DLEQ) it was made with the key the mint shows everybody, or a mint could mark coins.
    fn unblind(&self, mint: &str, outputs: &[Output], sigs: Vec<BlindSignature>) -> Result<Vec<(Proof, bool)>, String> {
        if sigs.len() != outputs.len() {
            return Err(format!("the mint signed {} of {} outputs", sigs.len(), outputs.len()));
        }
        let e = self.entry(mint)?;
        let mut out = Vec::new();
        for (o, sig) in outputs.iter().zip(sigs) {
            let keys = e.keys.get(&sig.keyset_id.to_string()).ok_or("signature from an unknown keyset")?;
            if u64::from(sig.amount) != o.amount || sig.keyset_id.to_string() != o.keyset {
                return Err("the mint signed something we did not ask for".into());
            }
            let key = keys.amount_key(sig.amount).ok_or("no key for that amount")?;
            let b = PublicKey::from_hex(&o.b).map_err(|e| e.to_string())?;
            sig.verify_dleq(key, b).map_err(|e| format!("the mint's signature does not prove its key ({e}); refusing coins that could be marked"))?;
            let r = SecretKey::from_hex(&o.r).map_err(|e| e.to_string())?;
            let secret = Secret::from_str(&o.secret).map_err(|e| e.to_string())?;
            let mut p = construct_proofs(vec![sig], vec![r], vec![secret], keys).map_err(|e| e.to_string())?;
            out.push((p.remove(0), o.send));
        }
        Ok(out)
    }

    // ---- operations ---------------------------------------------------------------------

    fn finish(&self, op: &Op, coins: Vec<(Proof, bool)>) -> Result<Value, String> {
        let (send, keep): (Vec<_>, Vec<_>) = coins.into_iter().partition(|(_, s)| *s);
        let send: Vec<Proof> = send.into_iter().map(|(p, _)| p).collect();
        let keep: Vec<Proof> = keep.into_iter().map(|(p, _)| p).collect();
        let got = sum(&keep);
        let token = if send.is_empty() { None } else { Some(encode(&op.mint, &op.unit, &send)?) };
        let op2 = op.clone();
        let tok = token.clone();
        self.change(move |s| {
            s.ops.retain(|o| o.id != op2.id);
            let e = s.mints.get_mut(&op2.mint).ok_or("unknown mint")?;
            e.proofs.extend(keep);
            let kind;
            match &op2.kind {
                OpKind::Mint { method, .. } => {
                    kind = "minted";
                    let _ = method;
                }
                OpKind::Swap { purpose, settles, .. } => {
                    if let Some(t) = &tok {
                        e.pending.insert(t.clone(), Pending { amount: sum(&send), unit: op2.unit.clone(), app: op2.app.clone(), grant: op2.grant.clone(), at: now_ms() });
                    }
                    if let Some(t) = settles {
                        e.pending.remove(t);
                    }
                    kind = match purpose.as_str() {
                        "send" => "sent",
                        "change" => "change",
                        "reclaim" => "returned",
                        _ => "received",
                    };
                    if let (Some(g), "change" | "reclaim") = (&op2.grant, purpose.as_str()) {
                        if let Some(g) = s.grants.iter_mut().find(|x| &x.id == g) {
                            g.refund(got, now_ms());
                        }
                    }
                }
                OpKind::Melt { .. } => return Err("a payment ends in finish_melt".into()),
            }
            let amount = if kind == "sent" { sum(&send) } else { got };
            Self::history(s, kind, &op2.mint, &op2.unit, amount, &op2.app);
            Ok(())
        })?;
        Ok(json!({ "amount": got, "token": token, "sent": token.as_ref().map(|_| op.amount) }))
    }

    fn drop_op(&self, id: &str, give_back: Vec<Proof>, settles: Option<String>) -> Result<(), String> {
        self.change(|s| {
            let op = s.ops.iter().find(|o| o.id == id).cloned();
            s.ops.retain(|o| o.id != id);
            if let Some(op) = op {
                if let Some(e) = s.mints.get_mut(&op.mint) {
                    e.proofs.extend(give_back);
                    if let Some(t) = settles {
                        e.pending.remove(&t);
                    }
                }
            }
            Ok(())
        })
    }

    /// Writes down coins that were spent elsewhere before this wallet could swap them.
    fn note_loss(&self, op: &Op, lost: u64) {
        if lost == 0 {
            return;
        }
        eprintln!("[cashu] {lost} {} of an operation were already spent", op.unit);
        let _ = self.change(|s| {
            Self::history(s, "lost", &op.mint, &op.unit, lost, &op.app);
            Ok(())
        });
    }

    fn set_error(&self, id: &str, err: &str) {
        let _ = self.change(|s| {
            if let Some(o) = s.ops.iter_mut().find(|o| o.id == id) {
                o.error = Some(err.chars().take(300).collect());
            }
            Ok(())
        });
    }

    /// Runs (or resumes) one written-down operation until it is done or must wait.
    pub fn run(&self, op_id: &str) -> Result<Value, String> {
        let op = self.read(|s| s.ops.iter().find(|o| o.id == op_id).cloned()).ok_or("no such operation")?;
        let guard = self.mint_lock(&op.mint);
        let _g = guard.lock().unwrap();
        let r = match &op.kind {
            OpKind::Mint { .. } => self.run_mint(&op),
            OpKind::Swap { .. } => self.run_swap(&op),
            OpKind::Melt { .. } => self.run_melt(&op),
        };
        if let Err(e) = &r {
            self.set_error(op_id, e);
        }
        r
    }

    /// Asks the mint for the operation's quote once (kept on disk); answers its id and request.
    fn ensure_quote(&self, op: &Op, c: &MintClient) -> Result<(String, Option<String>), String> {
        let OpKind::Mint { method, lock, quote, request, extra, .. } = &op.kind else { return Err("not a mint operation".into()) };
        if let Some(q) = quote {
            return Ok((q.clone(), request.clone()));
        }
        let lock_key = SecretKey::from_hex(lock).map_err(|e| e.to_string())?;
        // A refused quote request leaves nothing at the mint: forget the operation (a lost
        // answer, by contrast, may have made a quote, and is asked again later).
        let q = match c.mint_quote(method, op.amount, &op.unit, &lock_key.public_key(), extra) {
            Ok(q) => q,
            Err(e) if e.starts_with("the mint refused (4") => {
                self.drop_op(&op.id, vec![], None)?;
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let id = q["quote"].as_str().ok_or("the mint sent no quote id")?.to_string();
        let request = q["request"].as_str().map(str::to_string);
        let expiry = q["expiry"].as_u64();
        let (qid, oid, req) = (id.clone(), op.id.clone(), request.clone());
        self.change(move |s| {
            if let Some(OpKind::Mint { quote, request: r, expiry: x, .. }) = s.ops.iter_mut().find(|o| o.id == oid).map(|o| &mut o.kind) {
                *quote = Some(qid);
                *r = req;
                *x = expiry;
            }
            Ok(())
        })?;
        Ok((id, request))
    }

    /// A mint operation's invoice, without waiting for it to be paid: `{ quote, request }`.
    pub fn mint_invoice(&self, op_id: &str) -> Result<Value, String> {
        let op = self.read(|s| s.ops.iter().find(|o| o.id == op_id).cloned()).ok_or("no such operation")?;
        let guard = self.mint_lock(&op.mint);
        let _g = guard.lock().unwrap();
        let e = self.entry(&op.mint)?;
        let c = MintClient::new(self.http(e.route), &op.mint, &op.id);
        let (quote, request) = self.ensure_quote(&op, &c).inspect_err(|e| self.set_error(op_id, e))?;
        Ok(json!({ "quote": quote, "request": request }))
    }

    fn run_mint(&self, op: &Op) -> Result<Value, String> {
        let OpKind::Mint { method, lock, .. } = &op.kind else { unreachable!() };
        let e = self.entry(&op.mint)?;
        let c = MintClient::new(self.http(e.route), &op.mint, &op.id);
        let lock_key = SecretKey::from_hex(lock).map_err(|e| e.to_string())?;
        let (quote, _) = self.ensure_quote(op, &c)?;
        // A payment shows up a moment after the quote (an allowance) or when somebody pays it
        // (an invoice): look a few times, then leave the operation waiting.
        let mut state = c.mint_quote_state(method, &quote)?;
        for _ in 0..20 {
            if quote_paid(&state, op.amount) || quote_issued(&state, op.amount) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
            state = c.mint_quote_state(method, &quote)?;
        }
        if quote_issued(&state, op.amount) {
            return self.restore_op(op, &c);
        }
        if !quote_paid(&state, op.amount) {
            return Ok(json!({ "state": "unpaid", "quote": quote, "request": state["request"], "expiry": state["expiry"] }));
        }
        let mut req = MintRequest { quote: quote.clone(), outputs: Self::blinded(&op.outputs)?, signature: None };
        req.sign(&lock_key).map_err(|e| e.to_string())?;
        let mut minted = c.mint(method, &req);
        // Mints that predate the domain-separated NUT-20 message (nutshell 0.20, older CDK) refuse
        // that signature: sign the legacy message once. Nothing was minted by the refusal.
        if minted.as_ref().is_err_and(|e| e.to_ascii_lowercase().contains("signature")) {
            req.sign_legacy(lock_key.clone()).map_err(|e| e.to_string())?;
            minted = c.mint(method, &req);
        }
        match minted {
            Ok(sigs) => {
                let coins = self.unblind(&op.mint, &op.outputs, sigs)?;
                let mut v = self.finish(op, coins)?;
                v["state"] = "done".into();
                Ok(v)
            }
            // The answer may have been lost after the mint signed: ask again.
            Err(e) => self.restore_op(op, &c).map_err(|_| e),
        }
    }

    /// The signatures the mint already gave for this operation's outputs.
    fn restore_op(&self, op: &Op, c: &MintClient) -> Result<Value, String> {
        let r = c.restore(Self::blinded(&op.outputs)?)?;
        let by_b: BTreeMap<String, BlindSignature> = r.outputs.iter().zip(r.signatures).map(|(o, s)| (o.blinded_secret.to_hex(), s)).collect();
        if op.outputs.iter().any(|o| !by_b.contains_key(&o.b)) {
            return Err("the mint has no signatures for this operation".into());
        }
        let sigs = op.outputs.iter().map(|o| by_b[&o.b].clone()).collect();
        let coins = self.unblind(&op.mint, &op.outputs, sigs)?;
        let mut v = self.finish(op, coins)?;
        v["state"] = "done".into();
        v["restored"] = true.into();
        Ok(v)
    }

    fn run_swap(&self, op: &Op) -> Result<Value, String> {
        let OpKind::Swap { inputs, purpose, settles } = &op.kind else { unreachable!() };
        let e = self.entry(&op.mint)?;
        let c = MintClient::new(self.http(e.route), &op.mint, &op.id);
        match c.swap(inputs.clone(), Self::blinded(&op.outputs)?) {
            Ok(sigs) => {
                let coins = self.unblind(&op.mint, &op.outputs, sigs)?;
                let mut v = self.finish(op, coins)?;
                v["state"] = "done".into();
                Ok(v)
            }
            Err(err) => {
                // Did the mint sign before the answer got lost?
                if let Ok(v) = self.restore_op(op, &c) {
                    return Ok(v);
                }
                // Are the coins we sent still unspent?
                let ys: Vec<PublicKey> = inputs.iter().filter_map(|p| p.y().ok()).collect();
                let states = c.check_state(ys.clone()).map_err(|_| err.clone())?;
                let unspent = states.states.iter().all(|s| s.state == cashu::nuts::State::Unspent);
                let spent = states.states.iter().all(|s| s.state == cashu::nuts::State::Spent);
                let ours = purpose == "send";
                if unspent && ours {
                    self.drop_op(&op.id, inputs.clone(), None)?;
                    return Err(format!("{err}; the coins are back in the wallet"));
                }
                if spent {
                    // Somebody else redeemed them (a token taken by its recipient, a node that used its
                    // coins): nothing comes back.
                    self.drop_op(&op.id, vec![], settles.clone())?;
                    return Ok(json!({ "state": "done", "amount": 0, "alreadySpent": true }));
                }
                // Some spent, some not, none in flight: keep what is still good instead of retrying a
                // swap the mint will refuse forever (PA-4).
                let pending = states.states.iter().any(|s| s.state == cashu::nuts::State::Pending);
                if pending {
                    // Another operation at the mint holds some of these coins; it settles them one
                    // way or the other, and this operation is retried after it.
                    return Err(format!("{err}; some coins are still in use at the mint, so this is retried later"));
                }
                if !pending && states.states.len() == ys.len() && ys.len() == inputs.len() {
                    let is_unspent = |p: &Proof| p.y().ok().is_some_and(|y| states.states.iter().any(|s| s.y == y && s.state == cashu::nuts::State::Unspent));
                    let good: Vec<Proof> = inputs.iter().filter(|p| is_unspent(p)).cloned().collect();
                    let lost = sum(inputs).saturating_sub(sum(&good));
                    if ours {
                        // Our own coins: the unspent ones go straight back.
                        self.drop_op(&op.id, good, None)?;
                        self.note_loss(op, lost);
                        return Err(format!("{err}; {lost} {} of these coins were already spent, the rest are back in the wallet", op.unit));
                    }
                    // Somebody else's token: swap what is left of it.
                    let fee = fee(&e.keysets, &good);
                    if sum(&good) <= fee {
                        self.drop_op(&op.id, vec![], settles.clone())?;
                        self.note_loss(op, lost);
                        return Ok(json!({ "state": "done", "amount": 0, "alreadySpent": true }));
                    }
                    let keyset = self.active_keyset(&op.mint, &op.unit, &op.id)?;
                    let amount = sum(&good) - fee;
                    let outputs = Self::outputs(keyset, &split(amount), false)?;
                    let next = self.change(|st| {
                        let o = st.ops.iter_mut().find(|o| o.id == op.id).ok_or("the operation is gone")?;
                        if let OpKind::Swap { inputs, .. } = &mut o.kind {
                            *inputs = good.clone();
                        }
                        o.outputs = outputs.clone();
                        o.amount = amount;
                        Ok(o.clone())
                    })?;
                    self.note_loss(op, lost);
                    return self.run_swap(&next);
                }
                Err(err)
            }
        }
    }

    // ---- paying out (NUT-05) --------------------------------------------------------------

    /// What paying `invoice` from `mint` costs: `{ quote, amount, feeReserve, expiry, invoice }`.
    pub fn quote_invoice(&self, mint: &str, unit: &str, invoice: &str) -> Result<Value, String> {
        let mint = normalize(mint)?;
        let invoice = invoice.trim();
        let invoice = invoice.strip_prefix("lightning:").or(invoice.strip_prefix("LIGHTNING:")).unwrap_or(invoice).to_ascii_lowercase();
        if !invoice.starts_with("ln") || invoice.len() > 4096 || !invoice.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("not a Lightning invoice".into());
        }
        let e = self.entry(&mint)?;
        let c = MintClient::new(self.http(e.route), &mint, &random_id());
        let q = c.melt_quote(&invoice, unit)?;
        let amount = q["amount"].as_u64().ok_or("the mint sent no amount")?;
        q["quote"].as_str().ok_or("the mint sent no quote id")?;
        Ok(json!({ "quote": q["quote"], "amount": amount, "feeReserve": q["fee_reserve"].as_u64().unwrap_or(0), "expiry": q["expiry"], "invoice": invoice, "mint": mint, "unit": unit }))
    }

    /// Writes down paying `invoice` with coins from `mint`, costing at most `max`: the coins
    /// leave the wallet into the operation, which `run` carries out. `pays`: a mint operation at
    /// another mint that this pays for. Answers the operation and the quote.
    pub fn prepare_melt(&self, mint: &str, unit: &str, invoice: &str, max: u64, pays: Option<String>) -> Result<(String, Value), String> {
        let q = self.quote_invoice(mint, unit, invoice)?;
        let mint = normalize(mint)?;
        let quote = q["quote"].as_str().unwrap_or_default().to_string();
        let (amount, reserve) = (q["amount"].as_u64().unwrap_or(0), q["feeReserve"].as_u64().unwrap_or(0));
        if amount == 0 || amount > MAX_LIMIT {
            return Err("the invoice must name an amount".into());
        }
        if amount + reserve > max {
            return Err(format!("this would cost up to {} {unit} with the routing fee, more than {max}", amount + reserve));
        }
        let iso = random_id();
        let keyset = self.active_keyset(&mint, unit, &iso)?;
        let e = self.entry(&mint)?;
        let unit_ids: Vec<Id> = e.keysets.iter().filter(|k| k.unit.to_string() == unit).map(|k| k.id).collect();
        let mine: Vec<Proof> = e.proofs.iter().filter(|p| unit_ids.contains(&p.keyset_id)).cloned().collect();
        // The coins cover the invoice, the routing reserve, and the mint's fee on the coins themselves.
        let mut need = amount + reserve;
        let coins = loop {
            let short = || format!("not enough at this mint: paying this takes up to {need} {unit}, it holds {}", sum(&mine));
            let chosen = pick(&mine, need).ok_or_else(short)?;
            let coins: Vec<Proof> = chosen.iter().map(|&i| mine[i].clone()).collect();
            let want = amount + reserve + fee(&e.keysets, &coins);
            if sum(&coins) >= want {
                break coins;
            }
            if want <= need || want > sum(&mine) {
                return Err(short());
            }
            need = want;
        };
        // Enough blank outputs to carry back any amount up to what may be left over.
        let over = sum(&coins).saturating_sub(amount + fee(&e.keysets, &coins));
        let blanks = (64 - over.leading_zeros()) as usize;
        let mut outputs = Self::outputs(keyset, &vec![1; blanks], false)?;
        outputs.iter_mut().for_each(|o| o.blank = true);
        let op = Op {
            id: random_id(),
            mint,
            unit: unit.into(),
            amount,
            outputs,
            kind: OpKind::Melt { invoice: q["invoice"].as_str().unwrap_or_default().into(), quote, reserve, inputs: coins.clone(), pays },
            app: USER.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        Ok((self.add_op(op, &coins)?, q))
    }

    fn run_melt(&self, op: &Op) -> Result<Value, String> {
        let OpKind::Melt { quote, inputs, .. } = &op.kind else { unreachable!() };
        let e = self.entry(&op.mint)?;
        let c = MintClient::new(self.http(e.route), &op.mint, &op.id);
        let state = |v: &Value| v["state"].as_str().unwrap_or("").to_ascii_uppercase();
        // Where it stands first: a resumed payment may be done, or under way.
        let now = c.melt_quote_state(quote)?;
        let r = match state(&now).as_str() {
            "PAID" => now,
            "PENDING" => return Ok(json!({ "state": "pending" })),
            _ => match c.melt(quote, inputs, Self::blinded(&op.outputs)?) {
                Ok(v) => v,
                // Refused, or the answer got lost: the quote says which.
                Err(err) => match c.melt_quote_state(quote) {
                    Ok(v) if state(&v) == "PAID" => v,
                    Ok(v) if state(&v) == "PENDING" => return Ok(json!({ "state": "pending" })),
                    Ok(_) => return self.melt_failed(op, &c, err),
                    Err(_) => return Err(err),
                },
            },
        };
        match state(&r).as_str() {
            "PAID" => self.finish_melt(op, &c, &r),
            "PENDING" => Ok(json!({ "state": "pending" })),
            _ => self.melt_failed(op, &c, "the mint could not pay the invoice".into()),
        }
    }

    /// The invoice was not paid: the coins go back to the wallet, those still unspent.
    fn melt_failed(&self, op: &Op, c: &MintClient, err: String) -> Result<Value, String> {
        let OpKind::Melt { inputs, .. } = &op.kind else { unreachable!() };
        let ys: Vec<PublicKey> = inputs.iter().filter_map(|p| p.y().ok()).collect();
        let states = c.check_state(ys.clone()).map_err(|_| err.clone())?;
        if states.states.len() != inputs.len() || states.states.iter().any(|s| s.state == cashu::nuts::State::Pending) {
            return Err(format!("{err}; the coins are still held at the mint, so this is looked at again later"));
        }
        let good: Vec<Proof> = inputs.iter().filter(|p| p.y().ok().is_some_and(|y| states.states.iter().any(|s| s.y == y && s.state == cashu::nuts::State::Unspent))).cloned().collect();
        let lost = sum(inputs).saturating_sub(sum(&good));
        self.drop_op(&op.id, good, None)?;
        self.note_loss(op, lost);
        Err(format!("{err}; the coins are back in the wallet"))
    }

    /// Paid: the change (signatures on our blank outputs, in their order) comes back in.
    fn finish_melt(&self, op: &Op, c: &MintClient, r: &Value) -> Result<Value, String> {
        let OpKind::Melt { inputs, pays, .. } = &op.kind else { unreachable!() };
        let mut sigs: Vec<BlindSignature> = serde_json::from_value(r["change"].clone()).unwrap_or_default();
        if sigs.is_empty() && !op.outputs.is_empty() {
            // The change went with a lost answer: the mint keeps the signatures (NUT-09).
            if let Ok(rr) = c.restore(Self::blinded(&op.outputs)?) {
                let by_b: BTreeMap<String, BlindSignature> = rr.outputs.iter().zip(rr.signatures).map(|(o, s)| (o.blinded_secret.to_hex(), s)).collect();
                sigs = op.outputs.iter().map_while(|o| by_b.get(&o.b).cloned()).collect();
            }
        }
        let change = self.unblind_change(&op.mint, &op.outputs, sigs)?;
        let back = sum(&change);
        let cost = sum(inputs).saturating_sub(back);
        let op2 = op.clone();
        self.change(move |s| {
            s.ops.retain(|o| o.id != op2.id);
            let e = s.mints.get_mut(&op2.mint).ok_or("unknown mint")?;
            e.proofs.extend(change);
            Self::history(s, "paid", &op2.mint, &op2.unit, cost, &op2.app);
            Ok(())
        })?;
        let mut v = json!({ "state": "done", "paid": op.amount, "fee": cost.saturating_sub(op.amount), "cost": cost, "preimage": r["payment_preimage"] });
        // Moving sats: the other mint sees its invoice paid and issues the coins.
        if let Some(m) = pays {
            match self.run(m) {
                Ok(x) => v["minted"] = x,
                Err(e) => v["mintError"] = e.into(),
            }
        }
        Ok(v)
    }

    /// Coins from the signatures on blank outputs, whatever amount each carries.
    fn unblind_change(&self, mint: &str, outputs: &[Output], sigs: Vec<BlindSignature>) -> Result<Vec<Proof>, String> {
        if sigs.len() > outputs.len() {
            return Err("the mint returned more change than it was asked for".into());
        }
        let e = self.entry(mint)?;
        let mut out = vec![];
        for (o, sig) in outputs.iter().zip(sigs) {
            if !o.blank || sig.keyset_id.to_string() != o.keyset {
                return Err("the mint signed something we did not ask for".into());
            }
            let keys = e.keys.get(&o.keyset).ok_or("signature from an unknown keyset")?;
            let key = keys.amount_key(sig.amount).ok_or("no key for that amount")?;
            let b = PublicKey::from_hex(&o.b).map_err(|e| e.to_string())?;
            sig.verify_dleq(key, b).map_err(|e| format!("the mint's signature does not prove its key ({e}); refusing coins that could be marked"))?;
            let r = SecretKey::from_hex(&o.r).map_err(|e| e.to_string())?;
            let secret = Secret::from_str(&o.secret).map_err(|e| e.to_string())?;
            let mut p = construct_proofs(vec![sig], vec![r], vec![secret], keys).map_err(|e| e.to_string())?;
            out.push(p.remove(0));
        }
        Ok(out)
    }

    /// Moves `amount` from one mint to another: the other mint makes an invoice, this one pays
    /// it. The routing fee comes on top, from `from`. Answers both operations.
    pub fn prepare_move(&self, from: &str, to: &str, unit: &str, amount: u64) -> Result<(String, String, Value), String> {
        let (from, to) = (normalize(from)?, normalize(to)?);
        if from == to {
            return Err("pick two different mints".into());
        }
        self.entry(&to)?;
        let (mint_op, _) = self.prepare_mint(&to, "bolt11", unit, amount, USER)?;
        let inv = match self.mint_invoice(&mint_op) {
            Ok(v) => v["request"].as_str().map(str::to_string),
            Err(e) => {
                let _ = self.drop_op(&mint_op, vec![], None);
                return Err(format!("{to}: {e}"));
            }
        };
        let Some(inv) = inv else {
            let _ = self.drop_op(&mint_op, vec![], None);
            return Err("the receiving mint made no invoice".into());
        };
        match self.prepare_melt(&from, unit, &inv, amount.saturating_mul(2).max(amount + 100), Some(mint_op.clone())) {
            Ok((melt_op, q)) => Ok((melt_op, mint_op, q)),
            Err(e) => {
                let _ = self.drop_op(&mint_op, vec![], None);
                Err(e)
            }
        }
    }

    fn add_op(&self, op: Op, take: &[Proof]) -> Result<String, String> {
        let id = op.id.clone();
        let take: Vec<String> = take.iter().map(|p| p.secret.to_string()).collect();
        self.change(|s| {
            if !take.is_empty() {
                let e = s.mints.get_mut(&op.mint).ok_or("unknown mint")?;
                let before = e.proofs.len();
                e.proofs.retain(|p| !take.contains(&p.secret.to_string()));
                if before - e.proofs.len() != take.len() {
                    return Err("those coins are no longer in the wallet".into());
                }
            }
            s.ops.push(op);
            Ok(())
        })?;
        Ok(id)
    }

    /// Swaps a token for coins only this wallet knows. The mint signs them blindly, so it
    /// can't link them to the token. `purpose`: receive, change or reclaim.
    pub fn receive(&self, token: &str, app: &str, allow_new_mint: bool, purpose: &str, settles: Option<String>, grant: Option<String>) -> Result<String, String> {
        let t = Token::from_str(token.trim()).map_err(|e| format!("not a Cashu token: {e}"))?;
        let mint = normalize(&t.mint_url().map_err(|e| e.to_string())?.to_string())?;
        let unit = t.unit().map(|u| u.to_string()).unwrap_or_else(|| "sat".into());
        if self.read(|s| !s.mints.contains_key(&mint)) {
            if !allow_new_mint {
                return Err(format!("this wallet does not use the mint {mint}; add it first"));
            }
            let route = if check_route(&mint, Route::Tor).is_ok() { Route::Tor } else { Route::Direct };
            self.add_mint(&mint, route)?;
        }
        let iso = random_id();
        let e = self.entry(&mint)?;
        let mut keysets = e.keysets.clone();
        let mut proofs = t.proofs(&keysets);
        if proofs.is_err() {
            self.ensure_keys(&mint, &[], &iso)?;
            keysets = self.entry(&mint)?.keysets;
            proofs = t.proofs(&keysets);
        }
        let proofs = proofs.map_err(|e| format!("the token's keysets: {e}"))?;
        let ids: Vec<String> = proofs.iter().map(|p| p.keyset_id.to_string()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        self.ensure_keys(&mint, &ids, &iso)?;
        let keyset = self.active_keyset(&mint, &unit, &iso)?;
        let total = sum(&proofs);
        let fee = fee(&self.entry(&mint)?.keysets, &proofs);
        if total <= fee {
            return Err("the token is worth less than the mint's fee".into());
        }
        let outputs = Self::outputs(keyset, &split(total - fee), false)?;
        let op = Op {
            id: random_id(),
            mint,
            unit,
            amount: total - fee,
            outputs,
            kind: OpKind::Swap { inputs: proofs, purpose: purpose.into(), settles },
            app: app.into(),
            grant,
            created_at: now_ms(),
            error: None,
        };
        self.add_op(op, &[])
    }

    /// Writes down a mint operation locked to a fresh key, and answers that key (public), so the
    /// caller can bind it into what the method needs (an allowance claim signs it).
    pub fn prepare_mint(&self, mint: &str, method: &str, unit: &str, amount: u64, app: &str) -> Result<(String, String), String> {
        let mint = normalize(mint)?;
        if amount == 0 || amount > MAX_LIMIT {
            return Err("amount out of range".into());
        }
        if !method.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') || method.is_empty() || method.len() > 32 {
            return Err("bad payment method".into());
        }
        let iso = random_id();
        let keyset = self.active_keyset(&mint, unit, &iso)?;
        let lock = SecretKey::generate();
        let op = Op {
            id: random_id(),
            mint,
            unit: unit.into(),
            amount,
            outputs: Self::outputs(keyset, &split(amount), false)?,
            kind: OpKind::Mint { method: method.into(), lock: lock.to_secret_hex(), quote: None, request: None, extra: Value::Null, expiry: None },
            app: app.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        let pubkey = lock.public_key().to_hex();
        Ok((self.add_op(op, &[])?, pubkey))
    }

    /// Sets what the payment method needs (merged into the quote request) on a prepared mint.
    pub fn set_mint_extra(&self, op: &str, app: &str, extra: Value) -> Result<(), String> {
        if !extra.is_object() && !extra.is_null() {
            return Err("extra must be a JSON object".into());
        }
        self.change(|s| {
            let o = s.ops.iter_mut().find(|o| o.id == op).ok_or("no such operation")?;
            if o.app != app && app != USER {
                return Err("not your operation".into());
            }
            match &mut o.kind {
                OpKind::Mint { quote: None, extra: x, .. } => {
                    *x = extra;
                    Ok(())
                }
                OpKind::Mint { .. } => Err("the quote was already asked for".into()),
                _ => Err("not a mint operation".into()),
            }
        })
    }

    /// Hands out coins worth at least `amount` as a token, without contacting the mint, under
    /// `app`'s grant. They stay pending until the app settles or returns them.
    pub fn spend(&self, app: &str, grant: &str, amount: u64) -> Result<Value, String> {
        if amount == 0 {
            return Err("amount must be positive".into());
        }
        self.change(|s| {
            let now = now_ms();
            let g = s.grants.iter_mut().find(|g| g.id == grant && g.app == app).ok_or("no such grant for this app")?;
            if g.state != GrantState::Active {
                return Err(format!("the grant is {:?}", g.state).to_lowercase());
            }
            let (mint, unit) = (g.mint.clone(), g.unit.clone());
            let e = s.mints.get_mut(&mint).ok_or("the grant's mint is gone")?;
            let unit_ids: Vec<Id> = e.keysets.iter().filter(|k| k.unit.to_string() == unit).map(|k| k.id).collect();
            let mine: Vec<Proof> = e.proofs.iter().filter(|p| unit_ids.contains(&p.keyset_id)).cloned().collect();
            // The limit first, so a short wallet is only ever reported within it; and the same
            // words whatever is short, so an app learns no more about the balance than it must (PA-11).
            let left = s.grants.iter_mut().find(|g| g.id == grant).unwrap().left(now);
            if amount > left {
                return Err(format!("over the limit: {left} {unit} left in this period"));
            }
            let chosen = pick(&mine, amount).ok_or("the wallet can't pay this now; ask the user to top up")?;
            let coins: Vec<Proof> = chosen.iter().map(|&i| mine[i].clone()).collect();
            let value = sum(&coins);
            let g = s.grants.iter_mut().find(|g| g.id == grant).unwrap();
            g.charge(value, now).map_err(|left| format!("over the limit: {left} {unit} left in this period"))?;
            let token = encode(&mint, &unit, &coins)?;
            let e = s.mints.get_mut(&mint).unwrap();
            let secrets: Vec<String> = coins.iter().map(|p| p.secret.to_string()).collect();
            e.proofs.retain(|p| !secrets.contains(&p.secret.to_string()));
            e.pending.insert(token.clone(), Pending { amount: value, unit: unit.clone(), app: app.into(), grant: Some(grant.into()), at: now });
            Self::history(s, "spent", &mint, &unit, value, app);
            let left = s.grants.iter_mut().find(|g| g.id == grant).unwrap().left(now);
            Ok(json!({ "token": token, "amount": value, "mint": mint, "unit": unit, "left": left }))
        })
    }

    /// An app is done with a token it spent: `change` (a token, may be empty) comes back in.
    pub fn settle(&self, app: &str, token: &str, change: &str) -> Result<Option<String>, String> {
        let (mint, p) = self.pending_of(app, token)?;
        if change.trim().is_empty() {
            self.change(|s| {
                if let Some(e) = s.mints.get_mut(&mint) {
                    e.pending.remove(token);
                }
                Ok(())
            })?;
            return Ok(None);
        }
        let t = Token::from_str(change.trim()).map_err(|e| format!("change is not a Cashu token: {e}"))?;
        if normalize(&t.mint_url().map_err(|e| e.to_string())?.to_string())? != mint {
            return Err("the change is from another mint".into());
        }
        Ok(Some(self.receive(change, &p.app, false, "change", Some(token.to_string()), p.grant.clone())?))
    }

    /// Takes back coins an app did not use (swapping them, so whoever saw the token can't).
    pub fn reclaim(&self, app: &str, token: &str) -> Result<String, String> {
        let (_, p) = self.pending_of(app, token)?;
        self.receive(token, &p.app, false, "reclaim", Some(token.to_string()), p.grant.clone())
    }

    fn pending_of(&self, app: &str, token: &str) -> Result<(String, Pending), String> {
        self.read(|s| {
            for (url, e) in &s.mints {
                if let Some(p) = e.pending.get(token) {
                    if p.app != app && app != USER {
                        return Err("not your token".to_string());
                    }
                    return Ok((url.clone(), p.clone()));
                }
            }
            Err("no such pending token".into())
        })
    }

    /// The user sends exactly `amount` as a token (swapping for change at the mint if needed).
    pub fn send(&self, mint: &str, unit: &str, amount: u64) -> Result<Value, String> {
        let mint = normalize(mint)?;
        let e = self.entry(&mint)?;
        let unit_ids: Vec<Id> = e.keysets.iter().filter(|k| k.unit.to_string() == unit).map(|k| k.id).collect();
        let mine: Vec<Proof> = e.proofs.iter().filter(|p| unit_ids.contains(&p.keyset_id)).cloned().collect();
        let chosen = pick(&mine, amount).ok_or("not enough in the wallet")?;
        let coins: Vec<Proof> = chosen.iter().map(|&i| mine[i].clone()).collect();
        if sum(&coins) == amount && fee(&e.keysets, &coins) == 0 {
            let token = encode(&mint, unit, &coins)?;
            self.change(|s| {
                let e = s.mints.get_mut(&mint).ok_or("unknown mint")?;
                let secrets: Vec<String> = coins.iter().map(|p| p.secret.to_string()).collect();
                e.proofs.retain(|p| !secrets.contains(&p.secret.to_string()));
                e.pending.insert(token.clone(), Pending { amount, unit: unit.into(), app: USER.into(), grant: None, at: now_ms() });
                Self::history(s, "sent", &mint, unit, amount, USER);
                Ok(())
            })?;
            return Ok(json!({ "token": token, "amount": amount, "state": "done" }));
        }
        let iso = random_id();
        let keyset = self.active_keyset(&mint, unit, &iso)?;
        let fee = fee(&self.entry(&mint)?.keysets, &coins);
        let total = sum(&coins);
        if total < amount + fee {
            return Err("not enough in the wallet to cover the mint's fee".into());
        }
        let mut outputs = Self::outputs(keyset, &binary(amount), true)?;
        outputs.extend(Self::outputs(keyset, &split(total - amount - fee), false)?);
        let op = Op {
            id: random_id(),
            mint,
            unit: unit.into(),
            amount,
            outputs,
            kind: OpKind::Swap { inputs: coins.clone(), purpose: "send".into(), settles: None },
            app: USER.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        let id = self.add_op(op, &coins)?;
        self.run(&id)
    }

    // ---- grants -------------------------------------------------------------------------

    /// An app asks to spend up to `limit` per `period` from `mint` in `unit`. The user decides.
    /// Asking again while a request is pending or active answers that one.
    /// `mint` is one mint URL, or a JSON array of the mints the app can use (the user picks one
    /// when approving).
    pub fn request_grant(&self, app: &str, mint: &str, unit: &str, limit: u64, period: &str, reason: &str) -> Result<Grant, String> {
        let mut choices: Vec<String> = vec![];
        if mint.trim_start().starts_with('[') {
            let list: Vec<String> = serde_json::from_str(mint).map_err(|_| "mints: a URL, or a JSON list of URLs")?;
            for m in list.iter().take(MAX_CHOICES + 1) {
                let m = normalize(m)?;
                if !choices.contains(&m) {
                    choices.push(m);
                }
            }
            if choices.is_empty() || choices.len() > MAX_CHOICES {
                return Err(format!("name 1 to {MAX_CHOICES} mints"));
            }
        } else {
            choices.push(normalize(mint)?);
        }
        let mint = choices[0].clone();
        if choices.len() == 1 {
            choices.clear();
        }
        let fits = |g: &Grant| if choices.is_empty() { g.mint == mint } else { choices.contains(&g.mint) };
        let period = Period::parse(period).ok_or("period: day, week, month or total")?;
        if limit == 0 || limit > MAX_LIMIT {
            return Err("limit out of range".into());
        }
        let reason: String = reason.chars().filter(|c| !c.is_control()).take(MAX_REASON).collect();
        if unit.is_empty() || unit.len() > 16 || !unit.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("bad unit".into());
        }
        self.change(|s| {
            // Already allowed at one of these mints (or waiting with the same choices): that one.
            if let Some(g) = s.grants.iter().find(|g| g.app == app && g.unit == unit && g.limit == limit && g.period == period && ((g.state == GrantState::Active && fits(g)) || (g.state == GrantState::Pending && g.mint == mint && g.choices == choices))) {
                return Ok(g.clone());
            }
            // A new request replaces the app's pending ones for these mints and unit.
            s.grants.retain(|g| !(g.app == app && g.unit == unit && g.state == GrantState::Pending && (fits(g) || g.choices.iter().any(|c| c == &mint || choices.contains(c)))));
            if s.grants.iter().filter(|g| g.app == app && g.state == GrantState::Pending).count() >= 5 {
                return Err("too many requests waiting".into());
            }
            let g = Grant {
                id: random_id(),
                app: app.into(),
                mint: mint.clone(),
                choices: choices.clone(),
                unit: unit.into(),
                limit,
                period,
                reason,
                state: GrantState::Pending,
                created_at: now_ms(),
                decided_at: None,
                spent: 0,
                period_index: period.index(now_ms()),
                spent_total: 0,
            };
            s.grants.push(g.clone());
            Ok(g)
        })
    }

    /// The user's answer. Approving an app's new grant ends its older active one for that mint
    /// and unit.
    pub fn decide_grant(&self, id: &str, state: GrantState) -> Result<Grant, String> {
        self.decide_grant_at(id, state, None)
    }

    /// The user's answer, with the mint they picked among the app's choices (approving only).
    pub fn decide_grant_at(&self, id: &str, state: GrantState, pick: Option<&str>) -> Result<Grant, String> {
        let pick = pick.map(normalize).transpose()?;
        self.change(|s| {
            let mut g = s.grants.iter().find(|g| g.id == id).cloned().ok_or("no such grant")?;
            if let Some(m) = &pick {
                if state != GrantState::Active || g.state != GrantState::Pending {
                    return Err("a mint is picked only when approving".into());
                }
                if m != &g.mint && !g.choices.contains(m) {
                    return Err("the app can't use that mint".into());
                }
                g.mint = m.clone();
            }
            match (g.state, state) {
                (GrantState::Pending, GrantState::Active | GrantState::Denied) => {}
                (GrantState::Active, GrantState::Revoked) => {}
                (GrantState::Pending, GrantState::Revoked) => {}
                _ => return Err(format!("can't go from {:?} to {:?}", g.state, state).to_lowercase()),
            }
            if state == GrantState::Active {
                // The app's older allowance for this unit, at this mint or one of its choices, ends.
                for o in s.grants.iter_mut().filter(|o| o.id != g.id && o.app == g.app && o.unit == g.unit && o.state == GrantState::Active && (o.mint == g.mint || g.choices.contains(&o.mint))) {
                    o.state = GrantState::Revoked;
                    o.decided_at = Some(now_ms());
                }
            }
            let mint = g.mint.clone();
            let g = s.grants.iter_mut().find(|g| g.id == id).unwrap();
            g.mint = mint;
            g.state = state;
            g.decided_at = Some(now_ms());
            Ok(g.clone())
        })
    }

    /// Drops denied and revoked grants older than a month, so the list doesn't grow forever.
    pub fn prune(&self) {
        let cutoff = now_ms().saturating_sub(30 * crate::grants::DAY_MS);
        let _ = self.change(|s| {
            s.grants.retain(|g| !(matches!(g.state, GrantState::Denied | GrantState::Revoked) && g.decided_at.unwrap_or(0) < cutoff));
            // A mint prepared but never asked for a quote made nothing at the mint: after an hour
            // nobody is coming back for it.
            let stale = now_ms().saturating_sub(3_600_000);
            s.ops.retain(|o| !(matches!(&o.kind, OpKind::Mint { quote: None, .. }) && o.created_at < stale));
            Ok(())
        });
    }

    // ---- views ----------------------------------------------------------------------------

    pub fn balances(e: &MintEntry) -> BTreeMap<String, u64> {
        let mut b: BTreeMap<String, u64> = e.keysets.iter().filter(|k| k.active).map(|k| (k.unit.to_string(), 0)).collect();
        for p in &e.proofs {
            let unit = e.keysets.iter().find(|k| k.id == p.keyset_id).map(|k| k.unit.to_string()).unwrap_or_else(|| "?".into());
            *b.entry(unit).or_default() += u64::from(p.amount);
        }
        b
    }

    /// Everything, for the user.
    pub fn overview(&self) -> Value {
        self.read(|s| {
            let mints: Vec<Value> = s
                .mints
                .values()
                .map(|e| {
                    let pending: Vec<Value> = e.pending.iter().map(|(t, p)| json!({ "token": t, "amount": p.amount, "unit": p.unit, "app": p.app, "at": p.at })).collect();
                    json!({ "url": e.url, "name": e.name, "route": e.route, "balances": Self::balances(e), "coins": e.proofs.len(), "pending": pending, "units": e.keysets.iter().filter(|k| k.active).map(|k| k.unit.to_string()).collect::<Vec<_>>() })
                })
                .collect();
            let ops: Vec<Value> = s
                .ops
                .iter()
                .map(|o| {
                    let (kind, request) = match &o.kind {
                        OpKind::Mint { method, request, .. } => (format!("mint:{method}"), request.clone()),
                        OpKind::Swap { purpose, .. } => (purpose.clone(), None),
                        OpKind::Melt { invoice, .. } => ("pay".to_string(), Some(invoice.clone())),
                    };
                    json!({ "id": o.id, "kind": kind, "mint": o.mint, "unit": o.unit, "amount": o.amount, "app": o.app, "error": o.error, "request": request, "createdAt": o.created_at })
                })
                .collect();
            json!({ "mints": mints, "grants": s.grants, "operations": ops, "history": s.history.iter().take(100).collect::<Vec<_>>() })
        })
    }

    /// What an app may see: its own grants and their budget left, nothing about the rest.
    pub fn app_view(&self, app: &str) -> Value {
        let now = now_ms();
        self.read(|s| {
            let grants: Vec<Value> = s
                .grants
                .iter()
                .filter(|g| g.app == app)
                .map(|g| {
                    let mut g = g.clone();
                    let left = g.left(now);
                    json!({ "id": g.id, "mint": g.mint, "unit": g.unit, "limit": g.limit, "period": g.period, "state": g.state, "left": left, "reason": g.reason })
                })
                .collect();
            let pending: Vec<Value> = s.mints.values().flat_map(|e| e.pending.iter().filter(|(_, p)| p.app == app).map(|(t, p)| json!({ "token": t, "amount": p.amount, "unit": p.unit, "at": p.at }))).collect();
            json!({ "grants": grants, "pending": pending })
        })
    }

    /// Operation ids that were interrupted (for a retry at start).
    pub fn interrupted(&self) -> Vec<String> {
        self.read(|s| s.ops.iter().filter(|o| !matches!(&o.kind, OpKind::Mint { quote: None, .. })).map(|o| o.id.clone()).collect())
    }

    /// Operations waiting on a mint that the wallet looks at again by itself: payments under
    /// way and swaps whose answer got lost (not invoices waiting for somebody to pay them).
    pub fn retryable(&self) -> Vec<String> {
        self.read(|s| s.ops.iter().filter(|o| matches!(&o.kind, OpKind::Melt { .. } | OpKind::Swap { .. })).map(|o| o.id.clone()).collect())
    }

    pub fn op_owner(&self, id: &str) -> Option<String> {
        self.read(|s| s.ops.iter().find(|o| o.id == id).map(|o| o.app.clone()))
    }

    /// The keyset ids a mint shows, for an app that compares them with what others see.
    pub fn keyset_ids(&self, mint: &str) -> Result<Vec<String>, String> {
        let mint = normalize(mint)?;
        Ok(self.entry(&mint)?.keysets.iter().filter(|k| k.active).map(|k| k.id.to_string()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_add_up() {
        for t in [1u64, 7, 127, 128, 1000, 4096, 123_456] {
            assert_eq!(split(t).iter().sum::<u64>(), t);
            assert_eq!(binary(t).iter().sum::<u64>(), t);
        }
        assert!(split(1000).iter().all(|&d| d <= 512));
    }

    struct NoNet;
    impl Http for NoNet {
        fn send(&self, _m: &str, _u: &str, _b: Option<&[u8]>, _i: &str) -> Result<(u16, Vec<u8>), String> {
            Err("offline".into())
        }
    }

    #[test]
    fn the_user_picks_the_mint_among_the_apps_choices() {
        let d = tempfile::tempdir().unwrap();
        let w = Wallet::open(d.path().join("w.json"), Arc::new(NoNet), Arc::new(NoNet), Arc::new(|_: &str| {})).unwrap();
        let list = r#"["https://mint.minibits.cash/Bitcoin","https://cashu.cz","https://cashu.cz/"]"#;
        let g = w.request_grant("app", list, "sat", 1000, "week", "pays").unwrap();
        assert_eq!(g.choices.len(), 2, "{:?}", g.choices);
        assert_eq!(g.state, GrantState::Pending);
        // Asking again is the same request.
        assert_eq!(w.request_grant("app", list, "sat", 1000, "week", "pays").unwrap().id, g.id);
        assert!(w.decide_grant_at(&g.id, GrantState::Active, Some("https://evil.example")).is_err());
        let a = w.decide_grant_at(&g.id, GrantState::Active, Some("https://cashu.cz")).unwrap();
        assert_eq!(a.mint, normalize("https://cashu.cz").unwrap());
        assert_eq!(a.state, GrantState::Active);
        // After a restart the app asks with the same list: it gets the active grant back.
        assert_eq!(w.request_grant("app", list, "sat", 1000, "week", "pays").unwrap().id, g.id);
        // A single mint still works the old way.
        let one = w.request_grant("other", "https://cashu.cz", "sat", 10, "day", "x").unwrap();
        assert!(one.choices.is_empty());
        assert!(w.request_grant("app", "[]", "sat", 1, "day", "x").is_err());
    }

    #[test]
    fn routes() {
        assert!(check_route("https://mint.example", Route::Tor).is_ok());
        assert!(check_route("http://abc.onion", Route::Tor).is_ok());
        assert!(check_route("http://abc.onion:3338", Route::Tor).is_ok());
        assert!(check_route("http://mint.example", Route::Tor).is_err());
        assert!(check_route("http://127.0.0.1:3338", Route::Direct).is_ok());
        assert!(check_route("https://mint.example", Route::Direct).is_err());
    }
}
