//! The wallet: coins per mint, operations that survive a crash, and grants.
//!
//! Every call to a mint that could lose its answer (minting, swapping) is written down first,
//! with the blinded outputs it sends. If the answer never arrives, the wallet asks the mint
//! again for those signatures (NUT-09) or checks the coins it sent (NUT-07), so a lost reply
//! never loses coins and never blocks a claim.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use cashu::dhke::{blind_message, construct_proofs};
use cashu::nuts::{BlindSignature, BlindedMessage, CurrencyUnit, Id, KeySetInfo, Keys, MintRequest, Proof, PublicKey, SecretKey, Token};
use cashu::secret::Secret;
use cashu::{Amount, MintUrl};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::grants::{Grant, GrantState, Period, MAX_LIMIT, MAX_REASON};
use crate::http::Http;
use crate::mint::{payment_proven, proof_of, quote_issued, quote_nothing_paid, quote_paid, quote_unpaid, MintClient};
use crate::seed::{derive, SeedInfo, SeedSource};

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
    /// The secrets of the token's coins, so nothing else credits them while the token is out.
    /// Older entries don't have them; the token itself is read then.
    #[serde(default)]
    pub secrets: Vec<String>,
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
    /// When `keysets` were last fetched (ms): older than `KEYSETS_FRESH_MS`, they are fetched
    /// again before outputs are made, so a keyset the mint rotated out isn't used (round 4, #1).
    #[serde(default)]
    pub keysets_at: u64,
    /// Tokens handed out and settled without change, whose coins the recipient may not have
    /// redeemed yet: their secrets stay here until the mint says they are spent, so a restore
    /// doesn't take them back (round 4, #6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone: Vec<Gone>,
    /// Added by the wallet itself (from a received token), not by the user: such a mint never
    /// keeps a mint the user added from working (round 5, low).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
    /// Something the user should know about this mint (a lookup that couldn't finish, a restore
    /// endpoint that fails), shown with the mint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// The mint had signed outputs this wallet had just derived: the recovery phrase is in use
    /// on another device (or this wallet's counters were wrong). INVARIANTS C1/F6: one active
    /// device per phrase is supported. No new outputs are made here until the user skips ahead
    /// or restores; the wallet doesn't try to work around it by itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elsewhere: bool,
    /// Coins a restore found held at the mint (a payment under way there, maybe by another
    /// device): kept aside, not in the balance, until the mint says they are unspent (credited)
    /// or spent (dropped). INVARIANTS A8.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<Proof>,
}

/// Where a phrase lookup at one mint got to, so a lookup cut short resumes there instead of
/// starting again at counter 0 (round 5, #1). Only for the seed `fp`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanPos {
    pub fp: String,
    pub keysets: BTreeMap<String, KeysetPos>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeysetPos {
    /// The next counter to ask about.
    pub from: u32,
    /// Empty batches in a row so far.
    pub empty: u32,
    /// One past the highest counter the mint has a signature for.
    pub signed_to: u32,
    pub done: bool,
}

/// The coins of a token the wallet no longer holds and doesn't know to be spent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Gone {
    pub secrets: Vec<String>,
    pub at: u64,
}

/// One blinded output we sent, with what we need to turn its signature into a coin.
#[derive(Clone, Serialize, Deserialize)]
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
    /// Derived from the wallet's seed (NUT-13), so the coin can be restored from the phrase.
    /// Outputs written before the phrase existed are random.
    #[serde(default)]
    pub det: bool,
    /// Its NUT-13 counter and which seed it came from (`SeedInfo::fingerprint`), so the counter
    /// can be given back when the mint never signed it (round 2, #2). Absent on older outputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
}

/// No secrets in debug output (S11).
impl std::fmt::Debug for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Output").field("amount", &self.amount).field("keyset", &self.keyset).field("send", &self.send).field("blank", &self.blank).field("det", &self.det).finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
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
        /// Paid by a melt at another mint (moving sats): the coins are owed, so the wallet keeps
        /// asking for them by itself (CW-3).
        #[serde(default)]
        paid: bool,
        /// The invoice of a move: nobody else pays it, so if the move never happens it's dropped.
        #[serde(default)]
        target: bool,
        /// When the quote is over by this device's clock (s): the time it was received plus its
        /// lifetime (at least `QUOTE_MIN_LIFE_S`), so a clock off from the mint's doesn't end
        /// it early (round 5, #4). Absent on older operations.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        due: Option<u64>,
        /// When the quote was asked for (s, this device's clock). Absent on older operations.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quote_at: Option<u64>,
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
        /// The proof of payment the mint once showed (preimage / `payment_proof`), written down
        /// the first time it is seen (0.2.8 audit, #1): a proven payment is never failed, even
        /// when a later answer leaves the proof out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proof: Option<Value>,
        /// When the proof was first written down (ms). The user may finish a proven payment by
        /// hand only once it has waited `HAND_FINISH_AFTER_MS` since (0.2.9 audit, F4).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proven_at: Option<u64>,
        /// Finished as paid by the user (ms), without its change (`finish_proven`). The payment
        /// stays: its blank outputs keep their counters held and counted (0.2.9 audit, F2/F3),
        /// and change the mint signs later is still taken in by the normal run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by_hand: Option<u64>,
    },
}

/// No lock key in debug output (S11).
impl std::fmt::Debug for OpKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpKind::Mint { method, quote, paid, target, .. } => {
                f.debug_struct("Mint").field("method", method).field("quote", quote).field("paid", paid).field("target", target).finish_non_exhaustive()
            }
            OpKind::Swap { inputs, purpose, .. } => f.debug_struct("Swap").field("inputs", &inputs.len()).field("purpose", purpose).finish_non_exhaustive(),
            OpKind::Melt { quote, reserve, inputs, .. } => f.debug_struct("Melt").field("quote", quote).field("reserve", reserve).field("inputs", &inputs.len()).finish_non_exhaustive(),
        }
    }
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

/// See `State::reserved`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reserved {
    /// Per seed fingerprint, per keyset: counters.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub counters: BTreeMap<String, BTreeMap<String, BTreeSet<u32>>>,
    /// Secrets of coins a proven payment paid with.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub secrets: BTreeSet<String>,
}

impl Reserved {
    pub fn is_empty(&self) -> bool {
        self.counters.is_empty() && self.secrets.is_empty()
    }

    fn of(&self, fp: &str, k: &str) -> Option<&BTreeSet<u32>> {
        self.counters.get(fp).and_then(|m| m.get(k))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub version: u32,
    pub mints: BTreeMap<String, MintEntry>,
    pub ops: Vec<Op>,
    pub grants: Vec<Grant>,
    pub history: VecDeque<HistoryItem>,
    /// Invoices this wallet paid (sha256), so the same one isn't paid twice.
    #[serde(default)]
    pub paid_invoices: VecDeque<String>,
    /// What new coins are derived from (NUT-13). Made when the wallet is created (or first
    /// opened by a version that has it).
    #[serde(default)]
    pub seed: Option<SeedInfo>,
    /// Per keyset id: the next NUT-13 counter. Advanced and written down before any output that
    /// uses it is sent, so no counter is ever used twice.
    #[serde(default)]
    pub counters: BTreeMap<String, u32>,
    /// Secrets of coins made before the wallet had a seed: the phrase can't restore them.
    #[serde(default)]
    pub legacy: BTreeSet<String>,
    /// Mints where a restored phrase has been looked up (NUT-09) and the counters moved past
    /// every coin it has there. A restored wallet makes no coins at a mint before that, or it
    /// would derive the very outputs the phrase already used (S1).
    #[serde(default)]
    pub scanned: BTreeSet<String>,
    /// Per keyset: counters given back after the mint refused their outputs without signing
    /// them. The keyset's counter steps back over them while they are its latest (round 2, #2),
    /// except after a restore (guarantee 2).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub spare: BTreeMap<String, BTreeSet<u32>>,
    /// Per keyset: counters of outputs let go of without the mint saying whether it signed them.
    /// They count as at stake (`unsettled`) until the mint is asked (`verify_lost`) or the phrase
    /// is looked up there (round 4, #3).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lost: BTreeMap<String, BTreeSet<u32>>,
    /// Per mint, per keyset: the counter before a phrase lookup began, written down until the
    /// lookup ends. A lookup cut short leaves its counters raised to where it looked; the next
    /// one starts from this, not from there (round 2, #1).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scan_floor: BTreeMap<String, BTreeMap<String, u32>>,
    /// Per mint: how far a phrase lookup that didn't finish got (round 5, #1).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scan_pos: BTreeMap<String, ScanPos>,
    /// Every NUT-13 derivation input (`derivation_of`) of every keyset this wallet has known,
    /// with that keyset's id. Append-only: kept when a mint is removed or its keysets are
    /// replaced, so a keyset colliding with one known before is still refused (K7; 0.2.7 audit).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub derivations: BTreeMap<String, String>,
    /// What payments finished by hand still hold when their mint is removed (0.2.10 audit):
    /// their blank outputs' counters and the coins they paid with. Append-only, kept across
    /// removing and adding the mint again, so a restore never frees those counters (the mint may
    /// still sign the payment's change on them) nor credits those coins (the payment is proven:
    /// F16). A counter leaves once a restore sees the mint signed it.
    #[serde(default, skip_serializing_if = "Reserved::is_empty")]
    pub reserved: Reserved,
    /// Keysets being looked up right now: no outputs are made from them meanwhile.
    #[serde(skip)]
    pub scanning: BTreeSet<String>,
    /// A restore from a phrase is running: no outputs at all (S5), checked and set under the
    /// state lock together with what it guards (round 2, #3).
    #[serde(skip)]
    pub restoring: bool,
}

const HISTORY: usize = 300;

/// Most coins `split` makes before the rest goes in powers of two. Every output takes a counter,
/// so this also bounds the gap one failed operation leaves (S3): at most this + 7 + 40 for any
/// amount below 2^40. Small enough that the user's largest operation (a send: 30 + 79 outputs)
/// fits next to what apps may hold (`MAX_UNSETTLED_APPS`) under `MAX_UNSETTLED` (INVARIANTS C6).
pub const SPLIT_MOST: usize = 32;

/// The same split for everybody: many small coins, so a payment can be close to the price
/// without asking the mint for change, and says little about the wallet.
pub fn split(total: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut left = total;
    while left > 0 && out.len() < SPLIT_MOST {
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
    proofs.iter().fold(0u64, |a, p| a.saturating_add(u64::from(p.amount)))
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

/// Text from outside (a mint's name, an app's reason) as shown to the user: printable, no
/// markup, no control, format or bidi characters that could reorder what the user reads (S8).
pub fn clean_text(t: &str, max: usize) -> String {
    t.chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | '&' | '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// The host of a mint URL, lowercased, without brackets, port or path.
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let hostport = rest.split(['/', '?', '#']).next()?;
    if hostport.contains('@') {
        return None;
    }
    let host = if let Some(h) = hostport.strip_prefix('[') { h.split(']').next()? } else { hostport.rsplit_once(':').map_or(hostport, |(h, _)| h) };
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// The route for a mint the wallet adds by itself (a received token's mint, an approved grant's
/// mint, an app's mint request): Tor only, and never a name or address that stands for this
/// computer or a local network. A mint there is added only by hand, by the user (CW-1).
pub fn auto_route(url: &str) -> Result<Route, String> {
    let refuse = || format!("{url} isn't one of your mints yet. Add it by hand in Mints if you trust it (a mint on this computer or the local network is never added by itself)");
    check_route(url, Route::Tor).map_err(|_| refuse())?;
    let host = url_host(url).ok_or_else(refuse)?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let odd = match ip {
            std::net::IpAddr::V4(v) => v.is_unspecified() || v.is_broadcast() || v.is_multicast() || v.is_documentation() || v.octets()[0] == 0,
            std::net::IpAddr::V6(v) => v.is_unspecified() || v.is_multicast() || v.to_ipv4_mapped().is_some(),
        };
        if odd || crate::http::is_local(&ip) {
            return Err(refuse());
        }
    }
    let local_names = [".localhost", ".local", ".internal", ".lan", ".home", ".home.arpa", ".intranet", ".corp", ".private"];
    if host == "localhost" || !host.contains('.') || local_names.iter().any(|n| host.ends_with(n)) {
        return Err(refuse());
    }
    Ok(Route::Tor)
}

/// The most a keyset may charge per coin spent (parts per thousand of the smallest unit):
/// 10 units a coin. More is a broken or hostile mint (CW-6).
pub const MAX_FEE_PPK: u64 = 10_000;

fn sane_keysets(keysets: &[KeySetInfo]) -> Result<(), String> {
    if keysets.iter().any(|k| k.input_fee_ppk > MAX_FEE_PPK) {
        return Err("the mint asks an unreasonable fee per coin; not using it".into());
    }
    Ok(())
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
    let ppk = proofs.iter().fold(0u64, |a, p| a.saturating_add(keysets.iter().find(|k| k.id == p.keyset_id).map_or(0, |k| k.input_fee_ppk.min(MAX_FEE_PPK))));
    ppk.div_ceil(1000)
}

/// Makes the directory entry of `file` durable.
fn sync_dir(file: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = file.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// The wallet's coins are bearer secrets: its directory is 0700 and its files 0600, owned by
/// this user. A looser mode (a restored backup, an older version) is tightened; a file owned by
/// somebody else is refused (CW-5).
fn private_modes(file: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = my_uid();
        let tighten = |p: &std::path::Path, mode: u32| -> std::io::Result<()> {
            match std::fs::symlink_metadata(p) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        return Err(std::io::Error::other("is a symbolic link"));
                    }
                    if uid.is_some_and(|u| m.uid() != u) {
                        return Err(std::io::Error::other("belongs to another user"));
                    }
                    if m.permissions().mode() & 0o777 != mode {
                        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
                    }
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        };
        if let Some(dir) = file.parent() {
            tighten(dir, 0o700)?;
        }
        tighten(file, 0o600)?;
        tighten(&file.with_extension("tmp"), 0o600)?;
    }
    Ok(())
}

/// Reads a small private file of the wallet directory (callers.json) only after the directory
/// and the file are made private and owned by this user, and never through a symbolic link: the
/// file opened must be the very file checked (S7). None when it's missing or not trustworthy.
pub fn read_private(file: &std::path::Path) -> Option<String> {
    if let Some(dir) = file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = private_modes(file) {
        eprintln!("[cashu] not reading {}: {e}", file.display());
        return None;
    }
    let before = std::fs::symlink_metadata(file).ok()?;
    if !before.file_type().is_file() || before.len() > 64 * 1024 {
        return None;
    }
    let mut f = std::fs::File::open(file).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let now = f.metadata().ok()?;
        if now.ino() != before.ino() || now.dev() != before.dev() {
            return None;
        }
    }
    let mut t = String::new();
    std::io::Read::read_to_string(&mut f, &mut t).ok()?;
    Some(t)
}

/// This process's user id, read without libc (Linux; elsewhere the owner isn't checked).
#[cfg(unix)]
fn my_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// A second run of an operation that another run already finished.
pub const ALREADY_DONE: &str = "this was already finished";

fn invoice_hash(invoice: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(invoice.as_bytes()))
}

/// Why this invoice can't be paid again, if it can't (UX: a second press, a retry).
fn invoice_used(s: &State, invoice: &str) -> Option<String> {
    if s.ops.iter().any(|o| matches!(&o.kind, OpKind::Melt { invoice: i, .. } if i == invoice)) {
        return Some("this invoice is already being paid (see Activity)".into());
    }
    let h = invoice_hash(invoice);
    s.paid_invoices.iter().any(|x| *x == h).then(|| "this invoice was already paid from this wallet".into())
}

const RUN_AFTER: &str = "_runAfter";

/// The NUTs a mint must say it supports (NUT-06 info) before the wallet uses it (INVARIANTS
/// decisions 5, 6, 9): NUT-07 to tell what happened to coins after a lost answer, NUT-09 to fetch
/// signatures again and to restore from the phrase, NUT-12 so every signature proves its key.
/// Without them a lost answer can lose money for good (fault model F10, F12), so such a mint is
/// refused up front with the reason instead of failing later.
pub const REQUIRED_NUTS: [(&str, &str); 3] = [("7", "coin states (NUT-07)"), ("9", "restoring signatures (NUT-09)"), ("12", "signature proofs (NUT-12)")];

fn missing_nuts(info: &Value) -> Vec<&'static str> {
    REQUIRED_NUTS.iter().filter(|(n, _)| info["nuts"][*n]["supported"].as_bool() != Some(true)).map(|(_, what)| *what).collect()
}

/// What NUT-13 derives a keyset's coins from (INVARIANTS K7): for `00` keysets only the id
/// reduced to 31 bits (`u32::from(id)`, as cashu 0.18.8's `Secret::from_seed` does), for `01`
/// keysets the whole id. Two keysets with the same one derive the same secrets from the same
/// phrase: a mint could make one on purpose to learn another mint's coins (Conduition's NUT-13
/// disclosure), so the wallet never uses two such keysets.
fn derivation_of(id: &Id) -> String {
    match id.get_version() {
        cashu::nuts::nut02::KeySetVersion::Version00 => format!("v1:{}", u32::from(*id)),
        cashu::nuts::nut02::KeySetVersion::Version01 => format!("v2:{id}"),
    }
}

/// A mint's own refusal (4xx): nothing it was asked happened. "Too many requests" and a
/// request timeout say nothing about the request itself.
fn refused(err: &str) -> bool {
    err.starts_with("the mint refused (4") && !err.starts_with("the mint refused (429)") && !err.starts_with("the mint refused (408)")
}

/// A refusal that settles what happened (INVARIANTS L4, CDK `is_definitive_failure`): the mint
/// refused this request and nothing of it can still happen. "Already spent" (11001), "outputs
/// already signed" (10002, 11003, 11008) and "already paid or pending" (20006) are not: they can
/// be a replay of a request that went through with its answer lost, or another device on the same
/// phrase. Those go to the recovery ladder (NUT-07 on the inputs, NUT-09 on the outputs), and
/// never release inputs or counters by themselves.
/// "Token is pending" (11005) and "Quote is pending" (20005) aren't either: the coins or the
/// payment are held by a request still under way (0.2.7 audit, M1).
fn definitive(err: &str) -> bool {
    refused(err) && !matches!(code_of(err), Some(10002 | 11001 | 11003 | 11005 | 11008 | 20005 | 20006)) && {
        let e = err.to_ascii_lowercase();
        !(e.contains("already spent") || e.contains("already signed") || e.contains("duplicate outputs") || e.contains("already paid or pending") || e.contains("pending"))
    }
}

/// A refusal saying the request's coins or quote are held by a request still under way ("Token
/// is pending" 11005, "Quote is pending" 20005, or such words). The recovery ladder must not
/// run on it: NUT-07 may still call the coins unspent while the payment goes on (0.2.8 audit,
/// #3). CDK's "Invoice already paid or pending" (20006) is about signed outputs and goes to the
/// ladder.
fn pending_refusal(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    refused(err) && (matches!(code_of(err), Some(11005 | 20005)) || (e.contains("pending") && !e.contains("already paid or pending")))
}

/// The mint says it has signed these outputs before: NUT error 10002, or CDK's "Duplicate
/// outputs" (11008). Only a hint for messages and the NUT-20 fallback: whether outputs were
/// signed is always asked of the mint itself (NUT-09, `signed_now`), never read from an error's
/// text (round 3, #1). CDK answers a mint or melt with signed outputs with "Invoice already paid
/// or pending" (20006), which says nothing about outputs at all.
fn already_signed(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    refused(err) && (e.contains("already signed") || e.contains("duplicate outputs") || e.contains("code 10002") || e.contains("code 11008"))
}

/// The NUT error code of a mint's refusal, if it gave one.
fn code_of(err: &str) -> Option<u64> {
    let i = err.rfind("(code ")?;
    err[i + 6..].trim_end_matches(')').trim().parse().ok()
}

/// A refusal about the coins handed in themselves: forged or unverifiable proofs, the same coin
/// twice, a bad witness. Asking again won't change it, so a received token is dropped for it.
/// Anything else (unknown, or possibly about our outputs) keeps the token (round 4, #1).
fn inputs_refused(err: &str) -> bool {
    if !refused(err) {
        return false;
    }
    let e = err.to_ascii_lowercase();
    matches!(code_of(err), Some(10001 | 10003 | 11007)) || e.contains("not verified") || e.contains("verification failed") || e.contains("duplicate inputs") || e.contains("witness")
}

/// A refusal that can be about our outputs' keyset: unknown or inactive (a rotation), or
/// outputs signed before. Fresh keysets and new outputs may get past it (round 4, #1).
fn outputs_refused(err: &str) -> bool {
    if !refused(err) {
        return false;
    }
    let e = err.to_ascii_lowercase();
    matches!(code_of(err), Some(12001 | 12002)) || e.contains("inactive keyset") || e.contains("keyset is inactive") || e.contains("keyset not") || e.contains("unknown keyset") || e.contains("keyset is not known")
}

/// A restore is running; the wallet makes no new coins meanwhile (S5).
pub const RESTORING: &str = "a restore is running; try again when it's done";

/// The phrase is being looked up at this mint; its keysets make no outputs meanwhile.
pub const LOOKING_UP: &str = "this wallet's recovery phrase is being looked up at this mint; try again in a moment";

/// Given-back counters kept per keyset (round 2, #2).
pub const SPARE_MAX: usize = 4096;

/// An app whose tokens the mint refused `MAX_REFUSED` times within `REFUSED_WINDOW_MS` can't
/// hand in more for a while: each refused token cost a request and counters (round 2, #2).
pub const MAX_REFUSED: usize = 5;
pub const REFUSED_WINDOW_MS: u64 = 10 * 60 * 1000;

/// The mint answered, and has no signatures for an operation's outputs.
const NO_SIGS: &str = "the mint has no signatures for this operation";
/// Some of an operation's outputs carry signatures that are not this operation's (only some of
/// them, or for other amounts): the mint signed them for another request, made with this
/// phrase elsewhere (decision 4). This operation never went through with them.
const SIGNED_ELSEWHERE: &str = "the mint signed some of these outputs for another request";

/// Counters that may end up unused below a signed one: those of outputs in unfinished
/// operations, those given back and not used again yet, and those let go of before the mint said
/// whether it signed them, per keyset. INVARIANTS C6: this stays below `SPEC_GAP` (190), so a
/// wallet that restores the spec's way (batches of 100, stopping after 3 empty ones in a row)
/// still finds every coin made after such a gap; our own restore looks further (500).
pub const MAX_UNSETTLED: usize = 180;
/// The gap promise of INVARIANTS C6.
pub const SPEC_GAP: usize = 190;
/// The part of `MAX_UNSETTLED` operations of apps may take, so an app can't keep the user from
/// making coins: what is left always fits the user's largest operation (a send: 30 + 79).
pub const MAX_UNSETTLED_APPS: usize = 60;
/// Too many counters under way at this mint.
pub const BUSY_COUNTERS: &str = "busy: too many wallet operations are under way at this mint; try again shortly";
/// Keysets older than this are fetched again before outputs are made from them (round 4, #1).
pub const KEYSETS_FRESH_MS: u64 = 5 * 60 * 1000;
/// Secrets of handed-out tokens kept per mint (round 4, #6); the oldest go first.
pub const GONE_MAX: usize = 5000;
/// Unpaid top-ups an app may have open at once (round 4, #7).
pub const MAX_APP_QUOTES: usize = 4;
/// A quote expired this long ago (s) and still unpaid is let go of (round 4, #7).
pub const QUOTE_GRACE_S: u64 = 600;
/// A quote's lifetime counts as at least this (s): measured from when it was received, by this
/// device's clock, which may be off from the mint's (round 5, #4).
pub const QUOTE_MIN_LIFE_S: u64 = 3600;

/// Whether a quote is over by this device's clock. Only a quote the mint gave an expiry can be:
/// one without (on-chain addresses, BOLT12 offers) stays payable for good, so it never is
/// (round 6, #1). `due` (+ grace) when known; for older operations the mint's `expiry` plus the
/// minimum lifetime and grace.
/// How long a quote without an expiry is kept before the user may force its mint out.
const FORCED_QUOTE_LIFE_S: u64 = 24 * 3600;
/// How long a proven payment waits for the mint before the user may finish it by hand
/// (0.2.9 audit, F4): the wallet looks at payments every two minutes.
pub const HAND_FINISH_AFTER_MS: u64 = 10 * 60 * 1000;

fn quote_over(expiry: Option<u64>, due: Option<u64>, now_s: u64) -> bool {
    let Some(x) = expiry else { return false };
    due.unwrap_or_else(|| x.saturating_add(QUOTE_MIN_LIFE_S)).saturating_add(QUOTE_GRACE_S) < now_s
}

// Whatever counters may be at stake stay within what any spec restore looks past (C6), and ours.
const _: () = assert!(MAX_UNSETTLED < SPEC_GAP && SPEC_GAP < (RESTORE_BATCH * RESTORE_GAP_BATCHES) as usize);
const _: () = assert!(MAX_UNSETTLED - MAX_UNSETTLED_APPS >= 30 + SPLIT_MOST + 7 + 40);

/// The phrase changed while it was being looked up at a mint.
const PHRASE_CHANGED: &str = "the wallet's recovery phrase changed during the lookup; nothing of it was kept";

pub type Notify = Arc<dyn Fn(&str) + Send + Sync>;

pub struct Wallet {
    file: PathBuf,
    s: Mutex<State>,
    tor: Arc<dyn Http>,
    direct: Arc<dyn Http>,
    notify: Notify,
    /// Mint calls of one mint run one at a time, so two operations never race on its coins.
    busy: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    /// Per app: when its received tokens were refused by the mint, in the last
    /// `REFUSED_WINDOW_MS` (round 2, #2).
    refusals: Mutex<BTreeMap<String, VecDeque<u64>>>,
    /// `RESTORE_MAX_REQUESTS`, lower in tests.
    max_requests: AtomicU32,
}

/// Clears the restore flag however the restore ends. The flag lives in the state, so it is
/// checked and set under the same lock as the counters it guards (round 2, #3); it is not
/// written to disk.
struct Restoring<'a>(&'a Mutex<State>);
impl Drop for Restoring<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.lock() {
            s.restoring = false;
        }
    }
}

/// Ends a phrase lookup's hold on its keysets however the lookup ends.
struct Scanning<'a>(&'a Mutex<State>, Vec<String>);
impl Drop for Scanning<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.lock() {
            for k in &self.1 {
                s.scanning.remove(k);
            }
        }
    }
}

impl Wallet {
    /// Opens the wallet kept in `file` (0600), or a new one.
    pub fn open(file: PathBuf, tor: Arc<dyn Http>, direct: Arc<dyn Http>, notify: Notify) -> Result<Wallet, String> {
        let shown = |e: &dyn std::fmt::Display| format!("wallet file {}: {e}", file.display());
        private_modes(&file).map_err(|e| shown(&e))?;
        // A temp file left behind is a save that never got renamed into place, so its change was
        // never reported done and no mint call it would lead to was made: it is thrown away,
        // never adopted (0.2.9 audit, F5). A change counts only once renamed (CW-2).
        let tmp = file.with_extension("tmp");
        if tmp.exists() {
            std::fs::remove_file(&tmp).map_err(|e| shown(&e))?;
            eprintln!("[cashu] dropped the temp file of a save that never finished");
        }
        let s = match std::fs::read(&file) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| shown(&e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State { version: 1, ..Default::default() },
            Err(e) => return Err(shown(&e)),
        };
        let mut s = s;
        // K7 history from the keysets a wallet of an older version already holds.
        let known: Vec<KeySetInfo> = s.mints.values().flat_map(|e| e.keysets.iter().cloned()).collect();
        Self::remember_keysets(&mut s, &known);
        let made = Self::ensure_seed(&mut s)?;
        let w = Wallet { file, s: Mutex::new(s), tor, direct, notify, busy: Mutex::new(BTreeMap::new()), refusals: Mutex::new(BTreeMap::new()), max_requests: AtomicU32::new(RESTORE_MAX_REQUESTS) };
        if made {
            w.save(&w.s.lock().unwrap())?;
        }
        Ok(w)
    }

    /// A wallet without a seed gets one. Coins it already holds (and those its unfinished
    /// operations will bring) were made at random and are marked as not restorable from the phrase.
    fn ensure_seed(s: &mut State) -> Result<bool, String> {
        if s.seed.is_some() {
            return Ok(false);
        }
        s.seed = Some(SeedInfo::generate(now_ms())?);
        let all = Self::all_secrets(s);
        s.legacy.extend(all);
        Ok(true)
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
        // A rename that fails leaves no complete tmp behind: the next open would adopt it and
        // bring back a change reported as failed (0.2.8 audit, #8).
        if let Err(e) = std::fs::rename(&tmp, &self.file) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        // The rename is durable only once the directory is (CW-2). Once renamed, the new state is
        // the one any open reads, so it counts as written: a failed directory sync is reported
        // in the log only, never as a failed change the next open would contradict.
        if let Err(e) = sync_dir(&self.file) {
            eprintln!("[cashu] syncing the wallet directory failed: {e}");
        }
        Ok(())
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

    /// Adds a mint (or changes how it is reached) and loads its keysets. The user's own: a mint
    /// the wallet added by itself before becomes the user's.
    pub fn add_mint(&self, url: &str, route: Route) -> Result<Value, String> {
        self.add_mint_as(url, route, false)
    }

    /// `add_mint`; `auto`: the wallet adds it by itself (a received token names it).
    fn add_mint_as(&self, url: &str, route: Route, auto: bool) -> Result<Value, String> {
        let url = normalize(url)?;
        check_route(&url, route)?;
        let c = MintClient::new(self.http(route), &url, &random_id());
        let info = c.info().map_err(|e| format!("the mint's info couldn't be read ({e}); not adding it"))?;
        let missing = missing_nuts(&info);
        if !missing.is_empty() {
            return Err(format!("this mint doesn't support {}, which this wallet needs to recover from lost answers and to restore from the recovery phrase; not adding it", missing.join(", ")));
        }
        let keysets = c.keysets()?;
        sane_keysets(&keysets)?;
        // Shown to the user: plain printable text only (no markup, no control or bidi characters).
        let name = info["name"].as_str().map(|n| clean_text(n, 80)).filter(|n| !n.is_empty());
        let mut at = url.clone();
        self.change(|s| {
            let auto = auto && s.mints.get(&url).is_none_or(|e| e.auto);
            Self::no_collision(s, &url, &keysets)?;
            if let Some(other) = Self::overlap(s, &url, &keysets) {
                if auto && !s.mints.contains_key(&url) {
                    at = other;
                    return Ok(());
                }
                return Err(Self::overlap_err(&url, &other));
            }
            let e = s.mints.entry(url.clone()).or_insert_with(|| MintEntry {
                url: url.clone(),
                route,
                name: None,
                keysets: vec![],
                keys: BTreeMap::new(),
                proofs: vec![],
                pending: BTreeMap::new(),
                added_at: now_ms(),
                keysets_at: 0,
                gone: vec![],
                auto,
                notice: None,
                elsewhere: false,
                held: vec![],
            });
            e.route = route;
            e.name = name.clone();
            e.keysets = keysets.clone();
            e.keysets_at = now_ms();
            e.auto = auto;
            Self::remember_keysets(s, &keysets);
            Ok(())
        })?;
        if at != url {
            return Ok(json!({ "mint": at, "name": self.entry(&at)?.name, "units": self.units(&at) }));
        }
        Ok(json!({ "mint": url, "name": name, "units": self.units(&url) }))
    }

    /// The mint this wallet already uses whose keysets overlap `keysets`, other than `mint`
    /// itself. The same keyset ids under two URLs (the same mint under another address, or a
    /// copy) would mix up counters and lookups (round 4, #5), so a second one is never added:
    /// the user is told which entry to remove, and a token naming the other address is taken in
    /// at the entry already there (round 6, #5).
    fn overlap(s: &State, mint: &str, keysets: &[KeySetInfo]) -> Option<String> {
        s.mints.iter().filter(|(u, _)| u.as_str() != mint).find(|(_, e)| keysets.iter().any(|k| e.keysets.iter().any(|x| x.id == k.id))).map(|(u, _)| u.clone())
    }

    /// INVARIANTS K7: refuses keysets that would derive the same secrets as another keyset this
    /// wallet knows, at any mint (inactive ones and other units included), or as each other.
    /// The very same keyset id at the same mint is not a collision.
    fn no_collision(s: &State, mint: &str, keysets: &[KeySetInfo]) -> Result<(), String> {
        // Keysets known before (a removed mint, a replaced keyset list) count too.
        for k in keysets {
            if let Some(other) = s.derivations.get(&derivation_of(&k.id)) {
                if *other != k.id.to_string() {
                    return Err(format!("{mint} lists a keyset ({}) that would derive the same coin secrets as keyset {other} this wallet used before: a mint can do that on purpose to learn another mint's coins; not using it", k.id));
                }
            }
        }
        let mut seen: BTreeMap<String, (String, Id)> = BTreeMap::new();
        for (u, e) in &s.mints {
            for k in &e.keysets {
                if u == mint && keysets.iter().any(|x| x.id == k.id) {
                    continue;
                }
                seen.insert(derivation_of(&k.id), (u.clone(), k.id));
            }
        }
        let mut mine: BTreeMap<String, Id> = BTreeMap::new();
        for k in keysets {
            let d = derivation_of(&k.id);
            if let Some(other) = mine.insert(d.clone(), k.id) {
                if other != k.id {
                    return Err(format!("{mint} lists two keysets ({other}, {}) that would derive the same coin secrets from the recovery phrase; not using it", k.id));
                }
            }
            if let Some((u, other)) = seen.get(&d) {
                if *other != k.id {
                    return Err(format!("{mint} lists a keyset ({}) that would derive the same coin secrets as keyset {other} of {u}: a mint can do that on purpose to learn another mint's coins; not using it", k.id));
                }
            }
        }
        Ok(())
    }

    /// Writes down the derivation inputs of keysets the wallet takes on (K7 history).
    fn remember_keysets(s: &mut State, keysets: &[KeySetInfo]) {
        for k in keysets {
            s.derivations.entry(derivation_of(&k.id)).or_insert_with(|| k.id.to_string());
        }
    }

    fn overlap_err(mint: &str, other: &str) -> String {
        format!("{mint} shows the same keysets as {other}, which this wallet already uses: it is the same mint under another address, or a copy of it. Remove {other} first to use this address")
    }

    /// Forgets a mint. Refused while it still holds coins, unless `force`. Asks the mint about
    /// its invoices (so run it off the dispatching thread). Holds the mint's lock throughout, so
    /// no operation there runs meanwhile (round 4, #4).
    pub fn remove_mint(&self, url: &str, force: bool) -> Result<Value, String> {
        let url = normalize(url)?;
        let lock = self.mint_lock(&url);
        let _g = lock.lock().unwrap();
        let e = self.entry(&url)?;
        if !force && (!e.proofs.is_empty() || !e.pending.is_empty()) {
            return Err("the mint still holds coins in this wallet".into());
        }
        // A top-up whose invoice was asked for may have been paid, and a paid one is claimable
        // for good: it goes only once the mint says it is unpaid (round 3, #3; 0.2.7 audit, M2).
        // The invoice of a move whose payment runs (at any mint) is never dropped: it may be paid
        // any moment (0.2.8 audit, #2), the same as `expire_quotes` and the pruning.
        let invoices: Vec<(String, String, String, bool, bool)> = self.read(|s| {
            let now_s = now_ms() / 1000;
            let paying = Self::paying(s);
            s.ops
                .iter()
                .filter(|o| o.mint == url && o.outputs.is_empty() && !paying.contains(&o.id))
                .filter_map(|o| match &o.kind {
                    // A quote without an expiry is never over by itself; one the user forces out
                    // counts as over a day after it was asked for (a bolt11 invoice's own expiry
                    // is far shorter), counted from when the quote was asked for (0.2.8 audit, #4).
                    OpKind::Mint { method, quote: Some(q), paid: false, expiry, due, quote_at, .. } => {
                        let asked = quote_at.unwrap_or(o.created_at / 1000);
                        let over = quote_over(*expiry, *due, now_s) || (force && expiry.is_none() && asked.saturating_add(FORCED_QUOTE_LIFE_S) < now_s);
                        Some((o.id.clone(), method.clone(), q.clone(), over, expiry.is_none()))
                    }
                    _ => None,
                })
                .collect()
        });
        let mut no_expiry = 0usize;
        let mut unpaid: BTreeSet<String> = BTreeSet::new();
        if !invoices.is_empty() {
            let c = MintClient::new(self.http(e.route), &url, &random_id());
            for (id, method, q, over, open_ended) in &invoices {
                match c.mint_quote_state(method, q) {
                    // Only an explicit "nobody paid" (round 5, #4); a custom method's "nothing paid
                    // yet" only when the user forces it out (round 6, #1).
                    // An invoice not yet over may still be paid, so it goes only once over, even
                    // forced (0.2.7 audit, H2). A mint that can't be asked keeps it, even forced:
                    // only the mint's explicit word drops an invoice (0.2.7 audit, M2).
                    Ok(v) if *over && (quote_unpaid(&v) || (force && quote_nothing_paid(&v))) => {
                        unpaid.insert(id.clone());
                        if *open_ended {
                            no_expiry += 1;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => eprintln!("[cashu] the mint couldn't be asked about an invoice, so it stays: {err}"),
                }
            }
        }
        self.change(|s| {
            let paying = Self::paying(s);
            let e = s.mints.get(&url).ok_or("unknown mint")?;
            if !force && (!e.proofs.is_empty() || !e.pending.is_empty()) {
                return Err("the mint still holds coins in this wallet".into());
            }
            // A payment, a swap, coins already paid for or an invoice that may have been paid are
            // under way there: removing the mint would forget them, even when forced (S10). An
            // invoice never asked for, or one the mint says nobody paid, may go.
            let running = s
                .ops
                .iter()
                .filter(|o| o.mint == url)
                .filter(|o| match &o.kind {
                    // A payment finished by hand only waits for change the user gave up.
                    OpKind::Melt { by_hand: Some(_), .. } => false,
                    OpKind::Swap { .. } | OpKind::Melt { .. } => true,
                    OpKind::Mint { quote, paid, .. } => *paid || !o.outputs.is_empty() || (quote.is_some() && !unpaid.contains(&o.id)) || paying.contains(&o.id),
                })
                .count();
            if running > 0 {
                return Err(format!("{running} operation(s) at this mint aren't finished yet, or an invoice there may have been paid (see Activity); removing it now could lose them"));
            }
            let ks: Vec<String> = e.keysets.iter().map(|k| k.id.to_string()).collect();
            s.mints.remove(&url);
            s.scanned.remove(&url);
            s.scan_floor.remove(&url);
            s.scan_pos.remove(&url);
            for k in &ks {
                s.lost.remove(k);
            }
            // A payment finished by hand is forgotten with its mint; what it holds isn't
            // (0.2.10 audit): its counters and the coins it paid with stay reserved.
            let mut res = std::mem::take(&mut s.reserved);
            for o in s.ops.iter().filter(|o| o.mint == url) {
                if let OpKind::Melt { by_hand: Some(_), inputs, .. } = &o.kind {
                    res.secrets.extend(inputs.iter().map(|p| p.secret.to_string()));
                    for x in o.outputs.iter().filter(|x| x.det) {
                        if let (Some(c), Some(f)) = (x.counter, x.seed.as_ref()) {
                            res.counters.entry(f.clone()).or_default().entry(x.keyset.clone()).or_default().insert(c);
                        }
                    }
                }
            }
            s.reserved = res;
            s.ops.retain(|o| o.mint != url);
            Ok(())
        })?;
        // An invoice without an expiry (an on-chain address, an offer) can still be paid after
        // it is dropped: whatever is paid to it then is lost. Said, not hidden (0.2.8 audit, #4).
        Ok(if no_expiry > 0 {
            json!({ "warning": format!("{no_expiry} invoice(s) without an expiry at this mint were dropped as unpaid; anything paid to them from now on is lost") })
        } else {
            json!({})
        })
    }

    /// The mint operations a running payment pays (a move's invoice at the other mint).
    fn paying(s: &State) -> BTreeSet<String> {
        s.ops.iter().filter_map(|o| if let OpKind::Melt { pays: Some(m), .. } = &o.kind { Some(m.clone()) } else { None }).collect()
    }

    fn units(&self, mint: &str) -> Vec<String> {
        self.read(|s| {
            let mut u: Vec<String> = s.mints.get(mint).map(|e| e.keysets.iter().filter(|k| k.active).map(|k| k.unit.to_string()).collect()).unwrap_or_default();
            u.sort();
            u.dedup();
            u
        })
    }

    /// Fetches the keysets a mint shows now (a rotation makes the old one inactive).
    fn refresh_keysets(&self, mint: &str, isolation: &str) -> Result<(), String> {
        let e = self.entry(mint)?;
        let keysets = MintClient::new(self.http(e.route), mint, isolation).keysets()?;
        sane_keysets(&keysets)?;
        self.change(|s| {
            Self::no_collision(s, mint, &keysets)?;
            if let Some(other) = Self::overlap(s, mint, &keysets) {
                return Err(Self::overlap_err(mint, &other));
            }
            Self::remember_keysets(s, &keysets);
            let e = s.mints.get_mut(mint).ok_or("unknown mint")?;
            e.keysets = keysets;
            e.keysets_at = now_ms();
            Ok(())
        })
    }

    /// The keysets a mint shows now, and the keys of those we need, each checked against its id.
    /// Keysets fetched more than `KEYSETS_FRESH_MS` ago are fetched again (round 4, #1); if that
    /// fails, the known ones do when they cover what is needed.
    fn ensure_keys(&self, mint: &str, need: &[String], isolation: &str) -> Result<(), String> {
        let e = self.entry(mint)?;
        let unknown = e.keysets.is_empty() || need.iter().any(|id| !e.keysets.iter().any(|k| k.id.to_string() == *id));
        if unknown {
            self.refresh_keysets(mint, isolation)?;
        } else if now_ms().saturating_sub(e.keysets_at) > KEYSETS_FRESH_MS {
            if let Err(err) = self.refresh_keysets(mint, isolation) {
                eprintln!("[cashu] couldn't fetch the keysets again ({err}); using the known ones");
            }
        }
        let e = self.entry(mint)?;
        let c = MintClient::new(self.http(e.route), mint, isolation);
        let mut fetched = BTreeMap::new();
        for id in need {
            if !e.keys.contains_key(id) {
                let ks = c.keys(id)?;
                fetched.insert(id.clone(), ks.keys);
            }
        }
        if fetched.is_empty() {
            return Ok(());
        }
        self.change(|s| {
            let e = s.mints.get_mut(mint).ok_or("unknown mint")?;
            e.keys.extend(fetched);
            Ok(())
        })
    }

    /// The active keyset for `unit` with the lowest fee, from keysets fetched lately.
    fn active_keyset(&self, mint: &str, unit: &str, isolation: &str) -> Result<Id, String> {
        let pick_id = |e: &MintEntry| e.keysets.iter().filter(|k| k.active && k.unit.to_string() == unit).min_by_key(|k| k.input_fee_ppk).map(|k| k.id);
        let e = self.entry(mint)?;
        let id = match pick_id(&e) {
            Some(id) if now_ms().saturating_sub(e.keysets_at) <= KEYSETS_FRESH_MS => id,
            _ => {
                if let Err(err) = self.refresh_keysets(mint, isolation) {
                    // Stale but known: still tried (a refusal makes the wallet look again).
                    if pick_id(&e).is_none() {
                        return Err(err);
                    }
                    eprintln!("[cashu] couldn't fetch the keysets again ({err}); using the known ones");
                }
                pick_id(&self.entry(mint)?).ok_or_else(|| format!("the mint has no active keyset for {unit}"))?
            }
        };
        self.ensure_keys(mint, &[id.to_string()], isolation)?;
        Ok(id)
    }

    /// New outputs, derived from the seed (NUT-13). Their counters are reserved and written
    /// down first: a crash after this skips them (restore tolerates gaps), never reuses them.
    #[cfg(test)]
    fn outputs(&self, keyset: Id, amounts: &[u64], send: bool) -> Result<Vec<Output>, String> {
        self.change(|s| Self::make_outputs(s, keyset, amounts, send, USER))
    }

    /// Counters of `k` (current seed) that may end up unused below a signed one: those in
    /// unfinished operations' outputs, and those given back and not used again (round 3, #2).
    fn unsettled(s: &State, k: &str) -> usize {
        let fp = s.seed.as_ref().map(|x| x.fingerprint());
        let held = s.ops.iter().flat_map(|o| &o.outputs).filter(|o| o.keyset == k && o.det && o.counter.is_some() && o.seed.is_some() && o.seed == fp).count();
        // Every lost counter counts: they sit below signed coins as much as the others do
        // (round 6, #3). A mint that can't be asked about them is answered "busy" with why, and
        // the user can skip ahead there (`skip_ahead`).
        // Reserved counters (a removed mint's hand-finished payments) count while the keyset's
        // mint is in the wallet again: that is when they sit below new coins there.
        let reserved = match (&fp, Self::mint_of_keyset(s, k)) {
            (Some(f), Some(_)) => s.reserved.of(f, k).map_or(0, |x| x.len()),
            _ => 0,
        };
        held + reserved + s.spare.get(k).map_or(0, |x| x.len()) + s.lost.get(k).map_or(0, |x| x.len())
    }

    /// A mint where new outputs wait for a phrase lookup, or for the mint to answer about
    /// earlier outputs: `skip_ahead` is the way out when that keeps failing.
    fn stuck(s: &State, e: &MintEntry) -> bool {
        e.elsewhere
            || s.scan_floor.contains_key(&e.url)
            || (s.seed.as_ref().is_some_and(|x| x.source == SeedSource::Restored) && !s.scanned.contains(&e.url))
            || e.keysets.iter().any(|k| s.lost.contains_key(&k.id.to_string()))
    }

    /// The mint a keyset belongs to.
    fn mint_of_keyset<'s>(s: &'s State, k: &str) -> Option<&'s MintEntry> {
        s.mints.values().find(|e| e.keysets.iter().any(|x| x.id.to_string() == k))
    }

    /// `outputs` inside a state change: the restore and lookup checks and the counters'
    /// reservation happen under one lock, so a restore can't start between them (round 2, #3).
    /// Given-back counters are used first, lowest first: each output says which counter it is,
    /// so they needn't follow each other, and the holes they fill are below signed coins
    /// (round 3, #2). `who` made the operation: apps share a smaller part of `MAX_UNSETTLED`.
    fn make_outputs(s: &mut State, keyset: Id, amounts: &[u64], send: bool, who: &str) -> Result<Vec<Output>, String> {
        let n = amounts.len();
        u32::try_from(n).map_err(|_| "too many outputs")?;
        let k = keyset.to_string();
        if s.restoring {
            return Err(RESTORING.into());
        }
        if s.scanning.contains(&k) {
            return Err(LOOKING_UP.into());
        }
        if Self::mint_of_keyset(s, &k).is_some_and(|e| e.elsewhere) {
            return Err(ELSEWHERE_NOTICE.into());
        }
        // Only the keyset's own mint's lookup counts (round 6, #6).
        let floored = match Self::mint_of_keyset(s, &k) {
            Some(e) => s.scan_floor.get(&e.url).is_some_and(|m| m.contains_key(&k)),
            None => s.scan_floor.values().any(|m| m.contains_key(&k)),
        };
        if floored {
            return Err("this wallet's recovery phrase is to be looked up at this mint again first; try again".into());
        }
        let info = s.seed.as_ref().ok_or("the wallet has no seed")?;
        let (seed, fp) = (info.bytes()?, info.fingerprint());
        // Reusing a given-back counter moves it from the pool into an operation: the count of
        // counters at stake grows only by the new ones.
        let spare_n = s.spare.get(&k).map_or(0, |x| x.len());
        let new = n.saturating_sub(spare_n);
        let cap = if who == USER { MAX_UNSETTLED } else { MAX_UNSETTLED_APPS };
        if new > 0 && Self::unsettled(s, &k) + new > cap {
            // Say why when it is counters waiting for the mint to answer about them (round 5, #2).
            let lost = s.lost.get(&k).map_or(0, |x| x.len());
            if lost > 0 {
                let why = Self::mint_of_keyset(s, &k).and_then(|e| e.notice.clone()).unwrap_or_else(|| "it hasn't been asked yet".into());
                let hint = if why.contains("Skip ahead") { "" } else { ". If this stays, use Skip ahead on the mint in the wallet's Mints list" };
                return Err(format!("{BUSY_COUNTERS} ({lost} earlier outputs wait for the mint to say whether it signed them: {why}){hint}"));
            }
            // Payments finished by hand keep their blank outputs held until the mint signs
            // their change (0.2.9 audit, F3): said, so a full budget isn't a mystery.
            let by_hand = s.ops.iter().filter(|o| matches!(&o.kind, OpKind::Melt { by_hand: Some(_), .. }) && o.outputs.iter().any(|x| x.keyset == k)).count();
            if by_hand > 0 {
                return Err(format!("{BUSY_COUNTERS} ({by_hand} payment(s) finished as paid by hand still hold outputs for change the mint hasn't signed)"));
            }
            return Err(BUSY_COUNTERS.into());
        }
        let mut counters: Vec<u32> = Vec::with_capacity(n);
        // Never a reserved counter (0.2.10 audit), from the pool or past the counter.
        let reserved: BTreeSet<u32> = s.reserved.of(&fp, &k).cloned().unwrap_or_default();
        if let Some(sp) = s.spare.get_mut(&k) {
            sp.retain(|c| !reserved.contains(c));
            while counters.len() < n {
                let Some(low) = sp.pop_first() else { break };
                counters.push(low);
            }
            if sp.is_empty() {
                s.spare.remove(&k);
            }
        }
        let c = s.counters.entry(k.clone()).or_insert(0);
        if let Some(&top) = reserved.iter().next_back() {
            if *c <= top {
                *c = top + 1;
            }
        }
        let start = *c;
        let more = u32::try_from(n - counters.len()).map_err(|_| "too many outputs")?;
        *c = c.checked_add(more).ok_or("the keyset's counter ran out")?;
        counters.extend(start..start + more);
        amounts
            .iter()
            .zip(counters)
            .map(|(&a, counter)| {
                let (secret, r) = derive(&seed, keyset, counter)?;
                let (b, r) = blind_message(&secret.to_bytes(), Some(r)).map_err(|e| e.to_string())?;
                Ok(Output { amount: a, keyset: k.clone(), secret: secret.to_string(), r: r.to_secret_hex(), b: b.to_hex(), send, blank: false, det: true, counter: Some(counter), seed: Some(fp.clone()) })
            })
            .collect()
    }

    /// Which of `outputs` the mint has signed, asked of the mint itself (NUT-09). The only way
    /// the wallet decides an output was never signed before giving its counter back: a mint's
    /// error text says nothing reliable about it (round 3, #1). Err when it can't be asked or
    /// answers for something else.
    fn signed_now(c: &MintClient, outputs: &[Output]) -> Result<BTreeSet<String>, String> {
        let mut signed = BTreeSet::new();
        for chunk in outputs.chunks(RESTORE_BATCH as usize) {
            let asked: BTreeSet<&str> = chunk.iter().map(|o| o.b.as_str()).collect();
            let r = c.restore(Self::blinded(chunk)?)?;
            if r.outputs.len() != r.signatures.len() || r.outputs.len() > chunk.len() {
                return Err("the mint's restore answer doesn't fit what was asked".into());
            }
            for o in &r.outputs {
                let b = o.blinded_secret.to_hex();
                if !asked.contains(b.as_str()) {
                    return Err("the mint answered for outputs we did not ask about".into());
                }
                signed.insert(b);
            }
        }
        Ok(signed)
    }

    /// Of outputs about to be let go of, those the mint confirms it never signed: their counters
    /// may be given back. Nothing when it can't be asked. When it signed some, this wallet's
    /// counters are behind what the phrase used (another device with the same phrase, or a
    /// counter wrongly given back): `true` says so, and the caller marks the mint
    /// (`mark_elsewhere`).
    fn verified_unsigned(&self, c: &MintClient, outputs: &[Output]) -> (Vec<Output>, bool) {
        let ours: Vec<Output> = outputs.iter().filter(|o| o.det && o.counter.is_some()).cloned().collect();
        if ours.is_empty() {
            return (vec![], false);
        }
        match Self::signed_now(c, &ours) {
            Ok(signed) => {
                let collided = !signed.is_empty();
                (ours.into_iter().filter(|o| !signed.contains(&o.b)).collect(), collided)
            }
            Err(e) => {
                eprintln!("[cashu] couldn't ask the mint whether outputs were signed ({e}); their counters are not used again");
                self.note_restore_failed(&c.url, &e);
                (vec![], false)
            }
        }
    }

    /// A NUT-09 restore request to `mint` failed with `err`: the cause is kept for the user.
    /// Whether the mint serves restore requests at all comes from its info (NUT-06) only, never
    /// from one failed request: a proxy's 404 must not make the wallet forget counters for good
    /// (round 6).
    fn note_restore_failed(&self, mint: &str, err: &str) {
        let _ = self.change(|s| {
            let Some(e) = s.mints.get_mut(mint) else { return Ok(()) };
            e.notice = Some(format!("{RESTORE_FAIL_NOTICE} ({}). If this stays, use Skip ahead", clean_text(err, 160)));
            Ok(())
        });
    }

    /// The mint had signed outputs this wallet had just derived: the phrase is in use elsewhere
    /// (INVARIANTS decision 4). No new outputs here until the user skips ahead or restores.
    fn mark_elsewhere(s: &mut State, mint: &str) {
        if let Some(e) = s.mints.get_mut(mint) {
            if !e.elsewhere {
                eprintln!("[cashu] {mint} had signed outputs this wallet had just made: the recovery phrase is in use elsewhere");
                // Where it was marked from, for the fuzzer's report.
                #[cfg(test)]
                MARKED_AT.with(|m| *m.borrow_mut() = std::backtrace::Backtrace::force_capture().to_string());
            }
            e.elsewhere = true;
            e.notice = Some(ELSEWHERE_NOTICE.into());
        }
    }

    /// The counters of `k` that unfinished operations' outputs of the seed `fp` hold, in order.
    fn held_counters(s: &State, k: &str, fp: &str) -> Vec<u32> {
        let mut v: Vec<u32> = s.ops.iter().flat_map(|o| &o.outputs).filter(|o| o.keyset == k && o.det && o.seed.as_deref() == Some(fp)).filter_map(|o| o.counter).collect();
        v.extend(s.reserved.of(fp, k).into_iter().flatten().copied());
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Outputs about to be written into an operation: those derived from a seed the wallet no
    /// longer has (a restore switched it after they were made) can't come back from the
    /// phrase, so their coins count as legacy (round 2, #3).
    fn attach(s: &State, outputs: &mut [Output]) {
        let fp = s.seed.as_ref().map(|x| x.fingerprint());
        for o in outputs.iter_mut().filter(|o| o.det) {
            if o.seed.is_some() && o.seed != fp {
                o.det = false;
            }
        }
    }

    /// Gives back the counters of outputs the mint never signed (it refused the request and the
    /// coins sent are unspent, or a payment's blank outputs it left unused), in the same state
    /// change that lets go of the outputs. While they are the keyset's latest, the counter
    /// steps back over them, so refused requests don't leave gaps a restore can't see past
    /// (round 2, #2). Only counters of the wallet's current seed, and only outputs that say
    /// which counter they are.
    fn give_back(s: &mut State, outputs: &[Output]) {
        let Some(fp) = s.seed.as_ref().map(|x| x.fingerprint()) else { return };
        let mut touched = BTreeSet::new();
        for o in outputs {
            if let (true, Some(c), Some(f)) = (o.det, o.counter, o.seed.as_ref()) {
                if *f == fp && !s.scanning.contains(&o.keyset) {
                    s.spare.entry(o.keyset.clone()).or_default().insert(c);
                    touched.insert(o.keyset.clone());
                }
            }
        }
        for k in touched {
            Self::compact(s, &k);
        }
    }

    /// Outputs let go of without the mint saying whether it signed them: their counters are set
    /// aside as lost, counted as at stake until the mint is asked (round 4, #3). Only counters
    /// of the wallet's current seed; a keyset being looked up settles them itself.
    /// Every mint the wallet uses serves NUT-09, so they can always be asked about later.
    fn abandon(s: &mut State, outputs: &[Output]) {
        let Some(fp) = s.seed.as_ref().map(|x| x.fingerprint()) else { return };
        for o in outputs {
            if let (true, Some(c), Some(f)) = (o.det, o.counter, o.seed.as_ref()) {
                if *f == fp && !s.scanning.contains(&o.keyset) {
                    let l = s.lost.entry(o.keyset.clone()).or_default();
                    l.insert(c);
                    while l.len() > SPARE_MAX {
                        let low = *l.iter().next().unwrap();
                        l.remove(&low);
                    }
                }
            }
        }
    }

    /// Steps a keyset's counter back over given-back counters at its top; forgets those at or
    /// above it, and keeps at most `SPARE_MAX`. Stepping back over a counter is using it again,
    /// under guarantee 1's rule (the mint confirmed it unsigned, no operation holds it), so it is
    /// done only where that holds: never after a restore, whose counter stays
    /// `max(current, last signed + 1)` (guarantee 2, R4; 0.2.7 audit).
    fn compact(s: &mut State, k: &str) {
        Self::compact_with(s, k, true);
    }

    fn compact_with(s: &mut State, k: &str, step_back: bool) {
        let Some(sp) = s.spare.get_mut(k) else { return };
        let c = s.counters.entry(k.to_string()).or_insert(0);
        sp.retain(|x| *x < *c);
        while step_back && *c > 0 && sp.remove(&(*c - 1)) {
            *c -= 1;
        }
        while sp.len() > SPARE_MAX {
            let low = *sp.iter().next().unwrap();
            sp.remove(&low);
        }
        if sp.is_empty() {
            s.spare.remove(k);
        }
    }

    /// Marks the coins an operation from before the seed brought in as not restorable.
    fn mark_legacy(s: &mut State, op: &Op, coins: &[Proof]) {
        let random: BTreeSet<&str> = op.outputs.iter().filter(|o| !o.det).map(|o| o.secret.as_str()).collect();
        if random.is_empty() {
            return;
        }
        for p in coins {
            let sec = p.secret.to_string();
            if random.contains(sec.as_str()) {
                s.legacy.insert(sec);
            }
        }
    }

    /// Takes a token off the pending list for good, other than by swapping its coins back (a
    /// reclaim): its coins are the recipient's now, redeemed or not, so their secrets go to
    /// `gone` and a restore doesn't take them back while they may still be unspent (round 4,
    /// #6; round 5, #3: settled with change, or with change that was spent already).
    fn retire_pending(e: &mut MintEntry, token: &str) {
        let Some(p) = e.pending.remove(token) else { return };
        let mut secrets = p.secrets;
        if secrets.is_empty() {
            if let Some(ps) = Token::from_str(token).ok().and_then(|t| t.proofs(&e.keysets).ok()) {
                secrets = ps.iter().map(|p| p.secret.to_string()).collect();
            }
        }
        if !secrets.is_empty() {
            e.gone.push(Gone { secrets, at: now_ms() });
            let mut n: usize = e.gone.iter().map(|g| g.secrets.len()).sum();
            while n > GONE_MAX && !e.gone.is_empty() {
                n -= e.gone.remove(0).secrets.len();
            }
        }
    }

    /// The secrets of a pending token's coins.
    fn pending_secrets(e: &MintEntry) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (t, p) in &e.pending {
            if !p.secrets.is_empty() {
                out.extend(p.secrets.iter().cloned());
            } else if let Some(ps) = Token::from_str(t).ok().and_then(|t| t.proofs(&e.keysets).ok()) {
                out.extend(ps.iter().map(|p| p.secret.to_string()));
            }
        }
        out
    }

    /// Every coin the wallet accounts for somewhere: in a mint's coins, in a token not settled,
    /// in an operation's inputs. Nothing in here is credited a second time (S2).
    fn held_secrets(s: &State) -> BTreeSet<String> {
        let mut have = BTreeSet::new();
        for e in s.mints.values() {
            have.extend(e.proofs.iter().map(|p| p.secret.to_string()));
            have.extend(Self::pending_secrets(e));
        }
        for o in &s.ops {
            if let OpKind::Swap { inputs, .. } | OpKind::Melt { inputs, .. } = &o.kind {
                have.extend(inputs.iter().map(|p| p.secret.to_string()));
            }
        }
        have.extend(s.reserved.secrets.iter().cloned());
        have
    }

    /// `held_secrets` and the outputs of unfinished operations: what restore must not credit,
    /// because an operation brings it in (S2).
    fn all_secrets(s: &State) -> BTreeSet<String> {
        let mut have = Self::held_secrets(s);
        for o in &s.ops {
            have.extend(o.outputs.iter().map(|x| x.secret.clone()));
        }
        // Tokens handed out whose coins may not be redeemed yet (round 4, #6), and coins a restore
        // found held at the mint (A8).
        for e in s.mints.values() {
            for g in &e.gone {
                have.extend(g.secrets.iter().cloned());
            }
            have.extend(e.held.iter().map(|p| p.secret.to_string()));
        }
        have
    }

    /// Coins a restore found held at a mint (INVARIANTS A8): asked about again; unspent ones are
    /// credited, spent ones dropped, held ones wait. Run by the wallet's background loop.
    pub fn check_held(&self) {
        let todo: Vec<(String, Route, Vec<Proof>)> = self.read(|s| s.mints.values().filter(|e| !e.held.is_empty()).map(|e| (e.url.clone(), e.route, e.held.clone())).collect());
        for (mint, route, held) in todo {
            let lock = self.mint_lock(&mint);
            let _g = lock.lock().unwrap();
            let c = MintClient::new(self.http(route), &mint, &random_id());
            let ys: Vec<PublicKey> = held.iter().filter_map(|p| p.y().ok()).collect();
            let Ok(st) = c.check_state(ys.clone()) else { continue };
            let state_of = |p: &Proof| p.y().ok().and_then(|y| st.states.iter().find(|x| x.y == y).map(|x| x.state));
            let unspent: Vec<Proof> = held.iter().filter(|p| state_of(p) == Some(cashu::nuts::State::Unspent)).cloned().collect();
            let settled: BTreeSet<String> = held.iter().filter(|p| matches!(state_of(p), Some(cashu::nuts::State::Unspent | cashu::nuts::State::Spent))).map(|p| p.secret.to_string()).collect();
            if settled.is_empty() {
                continue;
            }
            let _ = self.change(|s| {
                let e = s.mints.get_mut(&mint).ok_or("unknown mint")?;
                e.held.retain(|p| !settled.contains(&p.secret.to_string()));
                let unit = e.keysets.iter().find(|k| unspent.first().is_some_and(|p| p.keyset_id == k.id)).map(|k| k.unit.to_string()).unwrap_or_else(|| "sat".into());
                let got = Self::add_coins(s, &mint, unspent.clone())?;
                if got > 0 {
                    Self::history(s, "restored", &mint, &unit, got, USER);
                }
                Ok(())
            });
        }
    }

    /// Puts coins into a mint's purse, each at most once; answers what was added.
    fn add_coins(s: &mut State, mint: &str, coins: Vec<Proof>) -> Result<u64, String> {
        let mut have = Self::held_secrets(s);
        let e = s.mints.get_mut(mint).ok_or("unknown mint")?;
        let mut added = 0u64;
        for p in coins {
            if have.insert(p.secret.to_string()) {
                added = added.saturating_add(u64::from(p.amount));
                e.proofs.push(p);
            }
        }
        Ok(added)
    }

    /// New outputs for an operation on `keyset` (same amounts and roles as `op`'s), made in the
    /// change that lets go of the ones it has now: those in `free` (the mint refused them and
    /// says it never signed them) are given back, the rest set aside as lost (round 4, #1, #3).
    /// Nothing is reserved if the operation is gone.
    fn rekey_outputs(&self, op: &Op, keyset: Id, free: Vec<Output>) -> Result<Op, String> {
        let amounts: Vec<u64> = op.outputs.iter().map(|o| o.amount).collect();
        if amounts.is_empty() {
            return Err("the operation has no outputs".into());
        }
        self.change(|s| {
            let cur = s.ops.iter().find(|o| o.id == op.id).ok_or(ALREADY_DONE)?.outputs.clone();
            let mine: BTreeSet<&str> = cur.iter().map(|o| o.b.as_str()).collect();
            let free: Vec<Output> = free.into_iter().filter(|o| mine.contains(o.b.as_str())).collect();
            let freed: BTreeSet<&str> = free.iter().map(|o| o.b.as_str()).collect();
            let rest: Vec<Output> = cur.iter().filter(|o| !freed.contains(o.b.as_str())).cloned().collect();
            Self::give_back(s, &free);
            Self::abandon(s, &rest);
            let mut fresh = Self::make_outputs(s, keyset, &amounts, false, &op.app)?;
            for (n, o) in fresh.iter_mut().zip(&op.outputs) {
                n.send = o.send;
                n.blank = o.blank;
            }
            Self::attach(s, &mut fresh);
            let o = s.ops.iter_mut().find(|o| o.id == op.id).ok_or(ALREADY_DONE)?;
            o.outputs = fresh;
            Ok(o.clone())
        })
    }

    /// A restored phrase is looked up at a mint before the wallet makes coins there; otherwise
    /// it would derive outputs the phrase already used and the mint already signed (S1).
    fn ensure_scanned(&self, mint: &str) -> Result<(), String> {
        // A lookup cut short (round 2, #1) is finished before anything else too.
        let need = |s: &State| s.mints.contains_key(mint) && (s.scan_floor.contains_key(mint) || (s.seed.as_ref().is_some_and(|x| x.source == SeedSource::Restored) && !s.scanned.contains(mint)));
        // Counters let go of without an answer are asked about first (round 4, #3).
        let lost = |s: &State| s.mints.get(mint).is_some_and(|e| e.keysets.iter().any(|k| s.lost.contains_key(&k.id.to_string())));
        if !self.read(|s| need(s) || lost(s)) {
            return Ok(());
        }
        if self.read(|s| s.restoring) {
            return Err(RESTORING.into());
        }
        let lock = self.mint_lock(mint);
        let _g = lock.lock().unwrap();
        // A lookup settles lost counters too; without one due, the mint is asked about them
        // (and if it signed some, a lookup is due after all).
        if !self.read(need) && self.read(lost) {
            if let Err(e) = self.verify_lost(mint) {
                eprintln!("[cashu] couldn't ask the mint about counters let go of ({e}); asked again later");
                self.note_restore_failed(mint, &e);
            }
        }
        if self.read(need) {
            let seed = self.read(|s| s.seed.as_ref().ok_or("the wallet has no seed".to_string()).and_then(|x| x.bytes()))?;
            return match self.restore_mint(mint, &seed) {
                Ok(_) => Ok(()),
                Err(e) if e == LOOKING_UP || e == RESTORING || e == PHRASE_CHANGED => Err(e),
                // The mint stays blocked for new outputs: the wallet doesn't guess where the
                // phrase's coins end there. It says so, and the user can skip ahead (round 6, #2).
                Err(e) => {
                    let short = clean_text(&e, 160);
                    let _ = self.change(|s| {
                        if let Some(x) = s.mints.get_mut(mint) {
                            x.notice = Some(format!("{LOOKUP_NOTICE} ({short}). It is tried again before the next operation here; if it keeps failing, use Skip ahead"));
                        }
                        Ok(())
                    });
                    Err(format!("this wallet's recovery phrase hasn't been looked up at this mint yet, and that failed ({e}); try again, or use Skip ahead on the mint"))
                }
            };
        }
        Ok(())
    }

    /// Asks a mint (whose lock the caller holds) whether it signed the outputs of the counters set
    /// aside as lost: unsigned ones are given back, signed ones mean coins the wallet doesn't
    /// hold, so the phrase is looked up there before the next outputs (round 4, #3).
    fn verify_lost(&self, mint: &str) -> Result<(), String> {
        let (seed, fp) = self.read(|s| s.seed.as_ref().ok_or("the wallet has no seed".to_string()).and_then(|x| Ok((x.bytes()?, x.fingerprint()))))?;
        let todo: Vec<(String, Vec<u32>)> = self.read(|s| {
            s.mints.get(mint).map_or(vec![], |e| e.keysets.iter().filter_map(|k| s.lost.get(&k.id.to_string()).map(|l| (k.id.to_string(), l.iter().copied().collect()))).collect())
        });
        if todo.is_empty() {
            return Ok(());
        }
        let e = self.entry(mint)?;
        let c = MintClient::new(self.http(e.route), mint, &random_id());
        for (k, counters) in todo {
            let id = Id::from_str(&k).map_err(|e| e.to_string())?;
            let mut signed: BTreeSet<u32> = BTreeSet::new();
            for chunk in counters.chunks(RESTORE_BATCH as usize) {
                let mut by_b: BTreeMap<String, u32> = BTreeMap::new();
                let mut msgs = vec![];
                for &n in chunk {
                    let (secret, r) = derive(&seed, id, n)?;
                    let (b, _) = blind_message(&secret.to_bytes(), Some(r)).map_err(|e| e.to_string())?;
                    by_b.insert(b.to_hex(), n);
                    msgs.push(BlindedMessage::new(Amount::ZERO, id, b));
                }
                let rr = c.restore(msgs)?;
                if rr.outputs.len() != rr.signatures.len() || rr.outputs.len() > chunk.len() {
                    return Err("the mint's restore answer doesn't fit what was asked".into());
                }
                for o in &rr.outputs {
                    signed.insert(*by_b.get(&o.blinded_secret.to_hex()).ok_or("the mint answered for outputs we did not ask about")?);
                }
            }
            self.change(|s| {
                if s.seed.as_ref().map(|x| x.fingerprint()).as_ref() != Some(&fp) {
                    return Err(PHRASE_CHANGED.into());
                }
                if s.scanning.contains(&k) {
                    return Ok(());
                }
                if let Some(l) = s.lost.get_mut(&k) {
                    for n in &counters {
                        l.remove(n);
                    }
                    if l.is_empty() {
                        s.lost.remove(&k);
                    }
                }
                let free: BTreeSet<u32> = counters.iter().copied().filter(|n| !signed.contains(n)).collect();
                if !free.is_empty() {
                    s.spare.entry(k.clone()).or_default().extend(free);
                    Self::compact(s, &k);
                }
                if !signed.is_empty() {
                    Self::mark_elsewhere(s, mint);
                }
                Ok(())
            })?;
        }
        // The mint answered: a notice that its restore requests failed no longer holds.
        let _ = self.change(|s| {
            if let Some(e) = s.mints.get_mut(mint) {
                if e.notice.as_deref().is_some_and(|n| n.starts_with(RESTORE_FAIL_NOTICE)) {
                    e.notice = None;
                }
            }
            Ok(())
        });
        Ok(())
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
            // Another run of this operation finished it first: its coins are in already (W1).
            if !s.ops.iter().any(|o| o.id == op2.id) {
                return Err(ALREADY_DONE.into());
            }
            s.ops.retain(|o| o.id != op2.id);
            Self::mark_legacy(s, &op2, &keep);
            let got = Self::add_coins(s, &op2.mint, keep)?;
            let e = s.mints.get_mut(&op2.mint).ok_or("unknown mint")?;
            let kind;
            match &op2.kind {
                OpKind::Mint { method, .. } => {
                    kind = "minted";
                    let _ = method;
                }
                OpKind::Swap { purpose, settles, .. } => {
                    if let Some(t) = &tok {
                        e.pending.insert(
                            t.clone(),
                            Pending {
                                amount: sum(&send),
                                unit: op2.unit.clone(),
                                app: op2.app.clone(),
                                grant: op2.grant.clone(),
                                at: now_ms(),
                                secrets: send.iter().map(|p| p.secret.to_string()).collect(),
                            },
                        );
                    }
                    if let Some(t) = settles {
                        // A reclaim swapped the token's own coins: they are this wallet's again.
                        if purpose == "reclaim" {
                            e.pending.remove(t);
                        } else {
                            Self::retire_pending(e, t);
                        }
                    }
                    kind = match purpose.as_str() {
                        "send" => "sent",
                        "change" => "change",
                        "reclaim" => "returned",
                        "restorable" => "made restorable",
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
        self.drop_op_with(id, give_back, settles, vec![], false)
    }

    /// `drop_op`; `free`: outputs of the operation the mint confirmed it never signed
    /// (`verified_unsigned`), whose counters are given back (round 2, #2; round 3, #1).
    /// `collided`: the mint had signed some of them: the phrase is in use elsewhere.
    fn drop_op_with(&self, id: &str, give_back: Vec<Proof>, settles: Option<String>, free: Vec<Output>, collided: bool) -> Result<(), String> {
        self.change(|s| {
            let op = s.ops.iter().find(|o| o.id == id).cloned();
            s.ops.retain(|o| o.id != id);
            if let Some(op) = op {
                // Only outputs that are the operation's own.
                let mine: BTreeSet<&str> = op.outputs.iter().map(|o| o.b.as_str()).collect();
                let free: Vec<Output> = free.into_iter().filter(|o| mine.contains(o.b.as_str())).collect();
                let freed: BTreeSet<&str> = free.iter().map(|o| o.b.as_str()).collect();
                // The rest: signed (a collision, settled by the lookup) or not known (round 4, #3).
                let rest: Vec<Output> = op.outputs.iter().filter(|o| !freed.contains(o.b.as_str())).cloned().collect();
                Self::give_back(s, &free);
                Self::abandon(s, &rest);
                if collided {
                    Self::mark_elsewhere(s, &op.mint);
                }
                if let Some(e) = s.mints.get_mut(&op.mint) {
                    if let Some(t) = settles {
                        Self::retire_pending(e, &t);
                    }
                    Self::add_coins(s, &op.mint, give_back)?;
                }
            }
            Ok(())
        })
    }

    /// How many of `app`'s tokens the mint refused within `REFUSED_WINDOW_MS`.
    fn refused_lately(&self, app: &str) -> usize {
        let now = now_ms();
        let mut m = self.refusals.lock().unwrap();
        let Some(q) = m.get_mut(app) else { return 0 };
        while q.front().is_some_and(|t| now.saturating_sub(*t) > REFUSED_WINDOW_MS) {
            q.pop_front();
        }
        q.len()
    }

    fn note_refused(&self, app: &str) {
        let mut m = self.refusals.lock().unwrap();
        let q = m.entry(app.to_string()).or_default();
        q.push_back(now_ms());
        while q.len() > MAX_REFUSED * 4 {
            q.pop_front();
        }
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
        let mint = self.read(|s| s.ops.iter().find(|o| o.id == op_id).map(|o| o.mint.clone())).ok_or("no such operation")?;
        self.ensure_scanned(&mint)?;
        let mut r = self.run_guarded(&mint, op_id);
        // A top-up not paid yet: an allowance is paid a moment after its quote. Looked at a few
        // times without holding the mint's lock (round 4, #7), and run again once paid.
        if r.as_ref().is_ok_and(|v| v["state"] == "unpaid") && self.wait_paid(op_id) {
            r = self.run_guarded(&mint, op_id);
        }
        // A paid move: now the other mint's coins.
        if let Ok(v) = &mut r {
            if let Some(m) = v.as_object_mut().and_then(|o| o.remove(RUN_AFTER)).and_then(|m| m.as_str().map(str::to_string)) {
                match self.run(&m) {
                    Ok(x) => v["minted"] = x,
                    Err(e) => v["mintError"] = e.into(),
                }
            }
        }
        r
    }

    /// One run of an operation under its mint's lock.
    fn run_guarded(&self, mint: &str, op_id: &str) -> Result<Value, String> {
        let guard = self.mint_lock(mint);
        let _g = guard.lock().unwrap();
        // Read under the lock: a run that held it before may have finished it (W1).
        let op = self.read(|s| s.ops.iter().find(|o| o.id == op_id).cloned()).ok_or(ALREADY_DONE)?;
        self.run_locked(&op)
    }

    /// Looks at a mint operation's quote for up to ten seconds, without the mint's lock: true
    /// once it is paid (or issued).
    fn wait_paid(&self, op_id: &str) -> bool {
        let Some(op) = self.read(|s| s.ops.iter().find(|o| o.id == op_id).cloned()) else { return false };
        let OpKind::Mint { method, quote: Some(quote), .. } = &op.kind else { return false };
        let Ok(e) = self.entry(&op.mint) else { return false };
        let c = MintClient::new(self.http(e.route), &op.mint, &op.id);
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            match c.mint_quote_state(method, quote) {
                Ok(v) if quote_paid(&v, op.amount) || quote_issued(&v, op.amount) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
            if !self.read(|s| s.ops.iter().any(|o| o.id == op_id)) {
                return false;
            }
        }
        false
    }

    /// Drops Lightning (bolt11) top-ups whose quote is over (by `due`, this device's clock) and
    /// the mint answers explicitly that nobody paid, so the operations list doesn't grow with
    /// invoices nobody pays (round 4, #7). Never the invoice of a move whose payment runs
    /// (round 5, low), and never another method's: an on-chain address or an offer can be paid
    /// any time later (round 6, #1).
    pub fn expire_quotes(&self) {
        let now_s = now_ms() / 1000;
        let todo: Vec<(String, String)> = self.read(|s| {
            let paying: BTreeSet<&str> = s.ops.iter().filter_map(|o| if let OpKind::Melt { pays: Some(m), .. } = &o.kind { Some(m.as_str()) } else { None }).collect();
            s.ops
                .iter()
                .filter(|o| o.outputs.is_empty() && !paying.contains(o.id.as_str()))
                .filter(|o| matches!(&o.kind, OpKind::Mint { method, quote: Some(_), paid: false, expiry, due, .. } if method == "bolt11" && quote_over(*expiry, *due, now_s)))
                .map(|o| (o.id.clone(), o.mint.clone()))
                .collect()
        });
        for (id, mint) in todo {
            let lock = self.mint_lock(&mint);
            let _g = lock.lock().unwrap();
            let Some(op) = self.read(|s| s.ops.iter().find(|o| o.id == id).cloned()) else { continue };
            let (OpKind::Mint { method, quote: Some(q), paid: false, .. }, true) = (&op.kind, op.outputs.is_empty()) else { continue };
            if method != "bolt11" {
                continue;
            }
            if self.read(|s| s.ops.iter().any(|o| matches!(&o.kind, OpKind::Melt { pays: Some(m), .. } if *m == id))) {
                continue;
            }
            let Ok(e) = self.entry(&mint) else { continue };
            let c = MintClient::new(self.http(e.route), &mint, &random_id());
            match c.mint_quote_state(method, q) {
                Ok(v) if quote_unpaid(&v) => {
                    eprintln!("[cashu] dropping a top-up whose invoice expired unpaid");
                    let _ = self.drop_op(&id, vec![], None);
                }
                _ => {}
            }
        }
    }

    fn run_locked(&self, op: &Op) -> Result<Value, String> {
        let op_id = op.id.as_str();
        let op = op.clone();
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
        let OpKind::Mint { method, lock, quote, request, extra, .. } = &op.kind else {
            return Err("not a mint operation".into());
        };
        if let Some(q) = quote {
            return Ok((q.clone(), request.clone()));
        }
        let lock_key = SecretKey::from_hex(lock).map_err(|e| e.to_string())?;
        // A refused quote request leaves nothing at the mint: forget the operation (a lost
        // answer, by contrast, may have made a quote, and is asked again later).
        let q = match c.mint_quote(method, op.amount, &op.unit, &lock_key.public_key(), extra) {
            Ok(q) => q,
            Err(e) if refused(&e) => {
                self.drop_op(&op.id, vec![], None)?;
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let id = q["quote"].as_str().ok_or("the mint sent no quote id")?.to_string();
        let request = q["request"].as_str().map(str::to_string);
        let expiry = q["expiry"].as_u64();
        let now_s = now_ms() / 1000;
        let due = Some(now_s.saturating_add(expiry.map_or(0, |x| x.saturating_sub(now_s)).max(QUOTE_MIN_LIFE_S)));
        let (qid, oid, req) = (id.clone(), op.id.clone(), request.clone());
        // The operation may have gone meanwhile (its mint removed, pruned): then the invoice is
        // nobody's, and is never handed out (round 4, #4).
        self.change(move |s| {
            match s.ops.iter_mut().find(|o| o.id == oid).map(|o| &mut o.kind) {
                Some(OpKind::Mint { quote, request: r, expiry: x, due: d, quote_at: at, .. }) => {
                    *quote = Some(qid);
                    *r = req;
                    *x = expiry;
                    *d = due;
                    *at = Some(now_s);
                    Ok(())
                }
                _ => Err(ALREADY_DONE.to_string()),
            }
        })?;
        Ok((id, request))
    }

    /// A mint operation's invoice, without waiting for it to be paid: `{ quote, request }`.
    pub fn mint_invoice(&self, op_id: &str) -> Result<Value, String> {
        let mint = self.read(|s| s.ops.iter().find(|o| o.id == op_id).map(|o| o.mint.clone())).ok_or("no such operation")?;
        let guard = self.mint_lock(&mint);
        let _g = guard.lock().unwrap();
        let op = self.read(|s| s.ops.iter().find(|o| o.id == op_id).cloned()).ok_or(ALREADY_DONE)?;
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
        // One look under the lock; `run` waits for a payment without it (round 4, #7).
        let state = c.mint_quote_state(method, &quote)?;
        if quote_issued(&state, op.amount) {
            if op.outputs.is_empty() {
                return Err("the mint says it issued this quote, but this wallet never asked it to".into());
            }
            return self.restore_op(op, &c);
        }
        if !quote_paid(&state, op.amount) {
            return Ok(json!({ "state": "unpaid", "quote": quote, "request": state["request"], "expiry": state["expiry"] }));
        }
        // Paid: only now are the outputs made, so an invoice nobody pays takes no counters (it
        // would leave a gap a restore can't see past).
        let mut op = op.clone();
        if op.outputs.is_empty() {
            let keyset = self.active_keyset(&op.mint, &op.unit, &op.id)?;
            op = self.change(|s| {
                if s.ops.iter().find(|o| o.id == op.id).ok_or(ALREADY_DONE)?.outputs.is_empty() {
                    let mut fresh = Self::make_outputs(s, keyset, &split(op.amount), false, &op.app)?;
                    Self::attach(s, &mut fresh);
                    s.ops.iter_mut().find(|o| o.id == op.id).ok_or(ALREADY_DONE)?.outputs = fresh;
                }
                Ok(s.ops.iter().find(|o| o.id == op.id).ok_or(ALREADY_DONE)?.clone())
            })?;
        }
        for attempt in 0..2 {
            let mut req = MintRequest { quote: quote.clone(), outputs: Self::blinded(&op.outputs)?, signature: None };
            req.sign(&lock_key).map_err(|e| e.to_string())?;
            let mut minted = c.mint(method, &req);
            // Mints that predate the domain-separated NUT-20 message (nutshell 0.20, older CDK) refuse
            // that signature: sign the legacy message once. Nothing was minted by the refusal.
            if minted.as_ref().is_err_and(|e| e.to_ascii_lowercase().contains("signature") && !already_signed(e)) {
                req.sign_legacy(lock_key.clone()).map_err(|e| e.to_string())?;
                minted = c.mint(method, &req);
            }
            let err = match minted {
                Ok(sigs) => {
                    let coins = self.unblind(&op.mint, &op.outputs, sigs)?;
                    let mut v = self.finish(&op, coins)?;
                    v["state"] = "done".into();
                    return Ok(v);
                }
                Err(e) => e,
            };
            // The signatures count only if the mint issued THIS quote: signatures for the same
            // outputs could be old coins of the phrase, and taking them would leave the paid
            // quote unclaimed (reviewer #4).
            let now = c.mint_quote_state(method, &quote).map_err(|_| format!("{err}; looked at again later"))?;
            if quote_issued(&now, op.amount) {
                return self.restore_op(&op, &c).map_err(|_| err);
            }
            if !quote_paid(&now, op.amount) {
                return Err(err);
            }
            // Paid, not issued, and refused. Whether the outputs were signed before is asked of
            // the mint, not read from its error: CDK answers signed outputs with "Invoice already
            // paid or pending" (round 3, #1).
            let signed = match Self::signed_now(&c, &op.outputs) {
                Ok(x) => x,
                // The mint refused, says the quote is paid and not issued, and can't say whether
                // it signed these outputs (no restore support, or it fails). A quote mints once,
                // so fresh outputs past these can't be signed twice: the operation gets them, and
                // the refused ones are let go of (round 6, #2).
                Err(e) if attempt == 0 && refused(&err) => {
                    eprintln!("[cashu] the mint refused a paid top-up's outputs and can't be asked about them ({e}); minting with fresh ones");
                    if outputs_refused(&err) {
                        self.refresh_keysets(&op.mint, &op.id).map_err(|e| format!("{err}; {e}; looked at again later"))?;
                    }
                    let keyset = self.active_keyset(&op.mint, &op.unit, &op.id)?;
                    op = self.rekey_outputs(&op, keyset, vec![])?;
                    continue;
                }
                Err(e) => return Err(format!("{err}; couldn't ask the mint about the outputs ({e}); looked at again later")),
            };
            if signed.is_empty() {
                if attempt == 0 && outputs_refused(&err) {
                    // The keyset was rotated out (or isn't known): fetch the keysets again and
                    // mint on the active one. The mint refused these outputs and says it never
                    // signed them, so their counters are given back (round 4, #1).
                    eprintln!("[cashu] the mint refused the outputs' keyset; minting on its active keyset");
                    self.refresh_keysets(&op.mint, &op.id).map_err(|e| format!("{err}; {e}; looked at again later"))?;
                    let keyset = self.active_keyset(&op.mint, &op.unit, &op.id)?;
                    let free = op.outputs.clone();
                    op = self.rekey_outputs(&op, keyset, free)?;
                    continue;
                }
                // Not about our outputs: the operation keeps them and is tried again later.
                return Err(format!("{err}; looked at again later"));
            }
            // Those counters were used before: by the phrase on another device (INVARIANTS F6).
            // The paid quote stays; its outputs are let go of, and new ones are made once the
            // user has skipped ahead or restored (decision 4: no recovery of its own here).
            self.park(&op)?;
            return Err(format!("{err}; {ELSEWHERE_NOTICE}"));
        }
        Err("the mint keeps refusing these outputs; looked at again later".into())
    }

    /// The phrase is in use elsewhere at `op`'s mint: the mint is marked, and the operation lets
    /// go of its outputs (some are signed by the other device; the rest wait as lost until the
    /// user skips ahead). It is tried again later, with new outputs once the mint is unmarked.
    fn park(&self, op: &Op) -> Result<(), String> {
        self.change(|s| {
            let o = s.ops.iter_mut().find(|o| o.id == op.id).ok_or(ALREADY_DONE)?;
            let old = std::mem::take(&mut o.outputs);
            Self::abandon(s, &old);
            Self::mark_elsewhere(s, &op.mint);
            Ok(())
        })
    }

    /// A phrase lookup at a mint, as a restore does it (tests).
    #[cfg(test)]
    fn rescan_locked(&self, mint: &str) -> Result<(), String> {
        let seed = self.read(|s| s.seed.as_ref().ok_or("the wallet has no seed".to_string()).and_then(|x| x.bytes()))?;
        self.restore_mint(mint, &seed).map(|_| ())
    }

    /// The signatures the mint already gave for this operation's outputs. The caller has made
    /// sure the mint did carry out this operation (quote issued, inputs spent). Coins the mint
    /// says are spent are not taken (NUT-07).
    fn restore_op(&self, op: &Op, c: &MintClient) -> Result<Value, String> {
        if op.outputs.is_empty() {
            return Err(NO_SIGS.into());
        }
        let r = c.restore(Self::blinded(&op.outputs)?)?;
        if r.outputs.len() != r.signatures.len() || r.outputs.len() > op.outputs.len() {
            return Err("the mint's restore answer doesn't fit what was asked".into());
        }
        let by_b: BTreeMap<String, BlindSignature> = r.outputs.iter().zip(r.signatures).map(|(o, s)| (o.blinded_secret.to_hex(), s)).collect();
        if op.outputs.iter().all(|o| !by_b.contains_key(&o.b)) {
            return Err(NO_SIGS.into());
        }
        // An operation goes through whole (swap, mint) with the amounts asked: anything else is
        // another request's signatures on outputs this phrase made elsewhere.
        if op.outputs.iter().any(|o| by_b.get(&o.b).is_none_or(|s| u64::from(s.amount) != o.amount || s.keyset_id.to_string() != o.keyset)) {
            self.change(|s| {
                Self::mark_elsewhere(s, &op.mint);
                Ok(())
            })?;
            return Err(SIGNED_ELSEWHERE.into());
        }
        let sigs = op.outputs.iter().map(|o| by_b[&o.b].clone()).collect();
        let coins = self.unblind(&op.mint, &op.outputs, sigs)?;
        let ys: Vec<PublicKey> = coins.iter().map(|(p, _)| p.y().map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
        let st = c.check_state(ys.clone())?;
        let state_of = |y: &PublicKey| st.states.iter().find(|x| x.y == *y).map(|x| x.state);
        if ys.iter().any(|y| state_of(y).is_none()) {
            return Err("the mint didn't say where the restored coins stand; looked at again later".into());
        }
        // Held at the mint by a request under way (another device's, on the same phrase): not
        // credited; the operation stays until the mint says where they stand (A8, decision 11;
        // 0.2.7 audit, H3).
        if ys.iter().any(|y| state_of(y) == Some(cashu::nuts::State::Pending)) {
            return Err("some restored coins are held at the mint by a request under way; looked at again later".into());
        }
        let total = coins.len();
        let coins: Vec<(Proof, bool)> = coins.into_iter().zip(&ys).filter(|(_, y)| state_of(y) != Some(cashu::nuts::State::Spent)).map(|(c, _)| c).collect();
        if coins.len() < total {
            eprintln!("[cashu] {} restored coins of an operation were already spent; not taking them", total - coins.len());
        }
        let mut v = self.finish(op, coins)?;
        v["state"] = "done".into();
        v["restored"] = true.into();
        Ok(v)
    }

    fn run_swap(&self, op: &Op) -> Result<Value, String> {
        self.run_swap_at(op, 0)
    }

    fn run_swap_at(&self, op: &Op, depth: u32) -> Result<Value, String> {
        let OpKind::Swap { inputs, purpose, settles } = &op.kind else { unreachable!() };
        if op.outputs.is_empty() {
            // Its outputs were let go of after the mint refused them (interrupted before new
            // ones were made): nothing was swapped.
            if purpose == "send" {
                self.drop_op(&op.id, inputs.clone(), None)?;
                return Err("the send was interrupted; the coins are back in the wallet, send again".into());
            }
            let keyset = self.active_keyset(&op.mint, &op.unit, &op.id)?;
            let next = self.change(|s| {
                let amounts = if op.app == USER { split(op.amount) } else { binary(op.amount) };
                let mut fresh = Self::make_outputs(s, keyset, &amounts, false, &op.app)?;
                Self::attach(s, &mut fresh);
                let o = s.ops.iter_mut().find(|o| o.id == op.id).ok_or(ALREADY_DONE)?;
                o.outputs = fresh;
                Ok(o.clone())
            })?;
            return self.run_swap_at(&next, depth + 1);
        }
        let e = self.entry(&op.mint)?;
        let c = MintClient::new(self.http(e.route), &op.mint, &op.id);
        let err = match c.swap(inputs.clone(), Self::blinded(&op.outputs)?) {
            Ok(sigs) => {
                let coins = self.unblind(&op.mint, &op.outputs, sigs)?;
                let mut v = self.finish(op, coins)?;
                v["state"] = "done".into();
                return Ok(v);
            }
            Err(err) => err,
        };
        // Where the coins we sent stand says what happened. Every coin must be answered for:
        // an empty or partial answer decides nothing (reviewer #7).
        let ys: Vec<PublicKey> = inputs.iter().map(|p| p.y().map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
        let states = c.check_state(ys.clone()).map_err(|_| format!("{err}; looked at again later"))?;
        let state_of = |y: &PublicKey| states.states.iter().find(|s| s.y == *y).map(|s| s.state);
        if ys.is_empty() || ys.iter().any(|y| state_of(y).is_none()) {
            return Err(format!("{err}; the mint didn't say where the coins stand, so this is looked at again later"));
        }
        let count = |st: cashu::nuts::State| ys.iter().filter(|y| state_of(y) == Some(st)).count();
        if count(cashu::nuts::State::Pending) > 0 {
            // Another operation at the mint holds some of these coins; it settles them one way or
            // the other, and this operation is retried after it.
            return Err(format!("{err}; some coins are still in use at the mint, so this is retried later"));
        }
        let ours = purpose == "send";
        // How many outputs an operation of this caller makes for an amount (round 2, #2).
        let parts = |a: u64| if op.app == USER { split(a) } else { binary(a) };
        if count(cashu::nuts::State::Spent) == ys.len() {
            // Spent: by this swap, whose answer got lost, or by somebody else. Only the mint's
            // answer to "these outputs?" tells which; until it answers, the operation stays
            // (reviewer #2).
            return match self.restore_op(op, &c) {
                Ok(v) => Ok(v),
                Err(e) if e == SIGNED_ELSEWHERE => {
                    // Not by this swap (it would have all its outputs, as asked): the coins went
                    // elsewhere, and so did some of our counters. Nothing comes back; the counters
                    // are let go of, never used again, and the mint stays marked.
                    self.drop_op_with(&op.id, vec![], settles.clone(), vec![], true)?;
                    self.note_loss(op, if purpose == "send" { sum(inputs) } else { 0 });
                    Err(format!("{err}; the coins were spent elsewhere. {ELSEWHERE_NOTICE}"))
                }
                Err(e) if e == NO_SIGS => {
                    // Somebody else redeemed them (a token taken by its recipient): nothing comes
                    // back. The mint just said it signed none of our outputs (that answer is
                    // the check), so their counters are free again; an app handing in spent
                    // tokens counts as refused (round 2, #2).
                    self.drop_op_with(&op.id, vec![], settles.clone(), op.outputs.clone(), false)?;
                    if op.app != USER && purpose == "receive" {
                        self.note_refused(&op.app);
                    }
                    Ok(json!({ "state": "done", "amount": 0, "alreadySpent": true }))
                }
                Err(e) => Err(format!("{err}; the coins were spent, and the new ones couldn't be fetched yet ({e}); looked at again later")),
            };
        }
        // Some or all of the coins are unspent, so the swap did not happen (it is all or
        // nothing). Whether the mint signed our outputs before is asked of the mint, never read
        // from its error (CDK says "Duplicate outputs", others "already signed"; round 3, #1).
        // A counter is given back only when the mint answered this request with a refusal (a
        // request still on its way could yet be signed) and says it never signed it.
        let signed = Self::signed_now(&c, &op.outputs);
        if let Ok(sig) = &signed {
            if !sig.is_empty() {
                // Our outputs' counters were used before: by the phrase on another device
                // (INVARIANTS F6, decision 4). The mint is marked; nothing is worked around here.
                if ours {
                    // Our own coins go back (the unspent ones; all of them, as checked above).
                    let good: Vec<Proof> = inputs.iter().filter(|p| p.y().ok().is_some_and(|y| state_of(&y) == Some(cashu::nuts::State::Unspent))).cloned().collect();
                    self.drop_op_with(&op.id, good, None, vec![], true)?;
                    return Err(format!("{err}; the coins are back in the wallet. {ELSEWHERE_NOTICE}"));
                }
                // A token: its coins are good, so it is never dropped for this. It waits with no
                // outputs until the mint is unmarked.
                self.park(op)?;
                return Err(format!("{err}; {ELSEWHERE_NOTICE}"));
            }
        }
        if let Err(e) = &signed {
            self.note_restore_failed(&op.mint, e);
        }
        let checked = signed.is_ok();
        // The mint answered this very request with a refusal that settles it: nothing of it can
        // still happen (INVARIANTS L4).
        let definitive = definitive(&err);
        let free = |o: &Op| if checked && definitive { o.outputs.clone() } else { vec![] };
        if count(cashu::nuts::State::Unspent) == ys.len() {
            // Nothing happened at the mint.
            if outputs_refused(&err) && depth < 2 {
                // The outputs' keyset was rotated out (or isn't known): fetch the keysets again
                // and try once more with outputs on the active one. The token or the coins are
                // good, so they are never dropped for it (round 4, #1).
                eprintln!("[cashu] the mint refused the outputs' keyset; trying its active keyset");
                self.refresh_keysets(&op.mint, &op.id).map_err(|e| format!("{err}; {e}; looked at again later"))?;
                let keyset = self.active_keyset(&op.mint, &op.unit, &op.id)?;
                let next = self.rekey_outputs(op, keyset, free(op))?;
                return self.run_swap_at(&next, depth + 1);
            }
            if !definitive {
                // No answer, or one that isn't the mint's refusal: the request may still be on
                // its way, or carried out with its answer lost. The operation stays and the same
                // request is made again later; it is idempotent, and spent coins then show
                // what happened (round 4, #2).
                return Err(format!("{err}; looked at again later"));
            }
            if outputs_refused(&err) {
                return Err(format!("{err}; looked at again later"));
            }
            if ours {
                // The mint refused our own coins' swap: they go back.
                self.drop_op_with(&op.id, inputs.clone(), None, free(op), false)?;
                return Err(format!("{err}; the coins are back in the wallet"));
            }
            if checked && inputs_refused(&err) {
                // The mint won't take this token (forged, not verified, …) and says it signed none
                // of our outputs: nothing was received, and asking again won't change that
                // (reviewer #1). Any other refusal keeps a token whose coins are unspent
                // (round 3, #1; round 4, #1).
                self.drop_op_with(&op.id, vec![], None, free(op), false)?;
                if op.app != USER {
                    self.note_refused(&op.app);
                }
                return Err(format!("{err}; nothing was received"));
            }
            return Err(format!("{err}; looked at again later"));
        }
        // Some spent, some not: keep what is still good instead of retrying a swap the mint
        // will refuse forever (PA-4). Each round has fewer coins, so this ends.
        let is_unspent = |p: &Proof| p.y().ok().is_some_and(|y| state_of(&y) == Some(cashu::nuts::State::Unspent));
        let good: Vec<Proof> = inputs.iter().filter(|p| is_unspent(p)).cloned().collect();
        let lost = sum(inputs).saturating_sub(sum(&good));
        // Some inputs are spent, so this request can never be carried out, wherever it is:
        // outputs the mint confirms unsigned are free again.
        let free_old = if checked { op.outputs.clone() } else { vec![] };
        if ours {
            // Our own coins: the unspent ones go straight back.
            self.drop_op_with(&op.id, good, None, free_old, false)?;
            self.note_loss(op, lost);
            return Err(format!("{err}; {lost} {} of these coins were already spent, the rest are back in the wallet", op.unit));
        }
        // Somebody else's token: swap what is left of it.
        let fee = fee(&e.keysets, &good);
        if sum(&good) <= fee {
            self.drop_op_with(&op.id, vec![], settles.clone(), free_old, false)?;
            self.note_loss(op, lost);
            return Ok(json!({ "state": "done", "amount": 0, "alreadySpent": true }));
        }
        if depth >= 4 {
            // Coins of it are still good: never dropped, looked at again later.
            return Err(format!("{err}; part of the token was spent meanwhile, the rest is looked at again later"));
        }
        let keyset = self.active_keyset(&op.mint, &op.unit, &op.id)?;
        let amount = sum(&good) - fee;
        let next = self.change(|st| {
            // The refused outputs' counters first, then the new ones, in one change.
            let old = st.ops.iter().find(|o| o.id == op.id).ok_or("the operation is gone")?.outputs.clone();
            let mine: BTreeSet<&str> = old.iter().map(|o| o.b.as_str()).collect();
            let back: Vec<Output> = free_old.iter().filter(|o| mine.contains(o.b.as_str())).cloned().collect();
            Self::give_back(st, &back);
            let mut outputs = Self::make_outputs(st, keyset, &parts(amount), false, &op.app)?;
            Self::attach(st, &mut outputs);
            let o = st.ops.iter_mut().find(|o| o.id == op.id).ok_or("the operation is gone")?;
            if let OpKind::Swap { inputs, .. } = &mut o.kind {
                *inputs = good.clone();
            }
            o.outputs = outputs;
            o.amount = amount;
            Ok(o.clone())
        })?;
        self.note_loss(op, lost);
        self.run_swap_at(&next, depth + 1)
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
        self.read(|s| invoice_used(s, &invoice)).map_or(Ok(()), Err)?;
        let e = self.entry(&mint)?;
        let c = MintClient::new(self.http(e.route), &mint, &random_id());
        let q = c.melt_quote(&invoice, unit)?;
        let amount = q["amount"].as_u64().ok_or("the mint sent no amount")?;
        q["quote"].as_str().ok_or("the mint sent no quote id")?;
        let reserve = q["fee_reserve"].as_u64().unwrap_or(0);
        if amount == 0 || amount > MAX_LIMIT {
            return Err("the invoice must name an amount".into());
        }
        // Checked: the reserve comes from the mint (CW-6).
        let most = amount.checked_add(reserve).filter(|m| *m <= MAX_LIMIT).ok_or("the mint asks an unreasonable routing fee")?;
        // What the coins themselves cost to spend, so the most shown is the most it can cost (W9).
        let (_, input_fee) = self.melt_coins(&mint, unit, most)?;
        Ok(json!({ "quote": q["quote"], "amount": amount, "feeReserve": reserve, "inputFee": input_fee, "maxCost": most + input_fee, "expiry": q["expiry"], "invoice": invoice, "mint": mint, "unit": unit }))
    }

    /// Coins of `unit` at `mint` covering `most` and their own fee: the coins and that fee.
    fn melt_coins(&self, mint: &str, unit: &str, most: u64) -> Result<(Vec<Proof>, u64), String> {
        let e = self.entry(mint)?;
        let unit_ids: Vec<Id> = e.keysets.iter().filter(|k| k.unit.to_string() == unit).map(|k| k.id).collect();
        let mine: Vec<Proof> = e.proofs.iter().filter(|p| unit_ids.contains(&p.keyset_id)).cloned().collect();
        let mut need = most;
        loop {
            let short = || format!("not enough at this mint: paying this takes up to {need} {unit}, it holds {}", sum(&mine));
            let chosen = pick(&mine, need).ok_or_else(short)?;
            let coins: Vec<Proof> = chosen.iter().map(|&i| mine[i].clone()).collect();
            let f = fee(&e.keysets, &coins);
            let want = most.saturating_add(f);
            if sum(&coins) >= want {
                return Ok((coins, f));
            }
            if want <= need || want > sum(&mine) {
                return Err(short());
            }
            need = want;
        }
    }

    /// Writes down paying `invoice` with coins from `mint`, costing at most `max`: the coins
    /// leave the wallet into the operation, which `run` carries out. `pays`: a mint operation at
    /// another mint that this pays for. Answers the operation and the quote.
    pub fn prepare_melt(&self, mint: &str, unit: &str, invoice: &str, max: u64, pays: Option<String>) -> Result<(String, Value), String> {
        let q = self.quote_invoice(mint, unit, invoice)?;
        let mint = normalize(mint)?;
        let quote = q["quote"].as_str().unwrap_or_default().to_string();
        let (amount, reserve) = (q["amount"].as_u64().unwrap_or(0), q["feeReserve"].as_u64().unwrap_or(0));
        let most = amount + reserve; // checked in quote_invoice
        // A move pays exactly what the other mint is to issue (W8).
        if let Some(m) = &pays {
            let want = self.read(|s| s.ops.iter().find(|o| &o.id == m).map(|o| (o.amount, o.unit.clone()))).ok_or("the move's invoice is gone")?;
            if want != (amount, unit.to_string()) {
                return Err(format!("the invoice is for {amount} {unit}, the move for {} {}", want.0, want.1));
            }
        }
        self.ensure_scanned(&mint)?;
        let iso = random_id();
        let keyset = self.active_keyset(&mint, unit, &iso)?;
        let (coins, input_fee) = self.melt_coins(&mint, unit, most)?;
        // The whole cost, coin fees included, within what the user agreed to: a second quote may
        // differ from the one shown (W9).
        let cost = most.saturating_add(input_fee);
        if cost > max {
            return Err(format!("this would now cost up to {cost} {unit} with the fees, more than {max} (what was agreed); check the cost again"));
        }
        // Enough blank outputs to carry back any amount up to what may be left over.
        let e = self.entry(&mint)?;
        let over = sum(&coins).saturating_sub(amount.saturating_add(fee(&e.keysets, &coins)));
        let blanks = (64 - over.leading_zeros()) as usize;
        let inv = q["invoice"].as_str().unwrap_or_default().to_string();
        let mut op = Op {
            id: random_id(),
            mint,
            unit: unit.into(),
            amount,
            outputs: vec![],
            kind: OpKind::Melt { invoice: inv.clone(), quote, reserve, inputs: coins.clone(), pays, proof: None, proven_at: None, by_hand: None },
            app: USER.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        let id = op.id.clone();
        // Written down together with the check, so two payments of one invoice can't both start;
        // the blank outputs are made in the same change, so a refused check reserves no
        // counters (round 3, #6).
        self.change(|s| {
            if let Some(e) = invoice_used(s, &inv) {
                return Err(e);
            }
            // The move's invoice must still be there (pruned, its mint removed: round 4, #4).
            if let OpKind::Melt { pays: Some(m), .. } = &op.kind {
                if !s.ops.iter().any(|o| &o.id == m) {
                    return Err("the move's invoice is gone; check the cost again".into());
                }
            }
            let e = s.mints.get_mut(&op.mint).ok_or("unknown mint")?;
            let ys: Vec<_> = coins.iter().map(|p| p.secret.clone()).collect();
            if coins.iter().any(|c| !e.proofs.iter().any(|p| p.secret == c.secret)) {
                return Err("the coins changed meanwhile; try again".into());
            }
            e.proofs.retain(|p| !ys.contains(&p.secret));
            let mut outputs = Self::make_outputs(s, keyset, &vec![1; blanks], false, USER)?;
            outputs.iter_mut().for_each(|o| o.blank = true);
            Self::attach(s, &mut outputs);
            op.outputs = outputs;
            s.ops.push(op.clone());
            Ok(())
        })?;
        Ok((id, q))
    }

    fn run_melt(&self, op: &Op) -> Result<Value, String> {
        let OpKind::Melt { quote, inputs, .. } = &op.kind else { unreachable!() };
        let e = self.entry(&op.mint)?;
        let c = MintClient::new(self.http(e.route), &op.mint, &op.id);
        // A mint answering in the older format says `paid: true/false` instead of a state.
        let state = |v: &Value| match (v["state"].as_str(), v["paid"].as_bool()) {
            (Some(st), _) => st.to_ascii_uppercase(),
            (None, Some(true)) => "PAID".into(),
            (None, Some(false)) => "UNPAID".into(),
            (None, None) => String::new(),
        };
        // A proof seen before stays (F16, 0.2.8 audit #1): such a payment is never made again
        // nor failed, whatever the mint says now.
        if self.proven(&op.id) {
            let now = c.melt_quote_state(quote).unwrap_or(Value::Null);
            self.keep_proof(&op.id, &now)?;
            if state(&now) == "PAID" {
                return self.finish_melt(op, &c, &now);
            }
            return self.melt_proven(op, &c, &now);
        }
        // Where it stands first: a resumed payment may be done, or under way. A mint that no
        // longer knows the quote is asked about the coins instead (W7); a refusal that settles
        // nothing ("Quote is pending", …) is looked at again later (0.2.8 audit, #3).
        let now = match c.melt_quote_state(quote) {
            Ok(v) => v,
            Err(err) if refused(&err) && !pending_refusal(&err) => return self.melt_quote_gone(op, &c, err),
            Err(err) => return Err(err),
        };
        // Every answer's proof is written down before anything acts on it (0.2.9 audit, F1): a
        // PAID answer whose change can't be fetched yet leaves the proof behind as well.
        self.keep_proof(&op.id, &now)?;
        // A proof of payment comes first, whatever the state (F16; 0.2.8 audit, #5): never paid
        // again, never failed.
        let r = match state(&now).as_str() {
            "PAID" => now,
            _ if payment_proven(&now) => return self.melt_proven(op, &c, &now),
            "PENDING" => return Ok(json!({ "state": "pending" })),
            _ => match c.melt(quote, inputs, Self::blinded(&op.outputs)?) {
                Ok(v) => {
                    self.keep_proof(&op.id, &v)?;
                    v
                }
                Err(err) => match c.melt_quote_state(quote).and_then(|v| self.keep_proof(&op.id, &v).map(|_| v)) {
                    Ok(v) if state(&v) == "PAID" => v,
                    Ok(v) if payment_proven(&v) => return self.melt_proven(op, &c, &v),
                    Ok(v) if state(&v) == "PENDING" => return Ok(json!({ "state": "pending" })),
                    // The mint refused this very request and the quote isn't paid or under way:
                    // the ladder decides (INVARIANTS 13). NUT-07 on the coins says whether they
                    // come back, NUT-09 on the blank outputs whether this phrase is in use
                    // elsewhere ("Invoice already paid or pending" for outputs it signed before,
                    // decision 4). A refusal saying the payment is pending waits (0.2.8 audit, #3).
                    Ok(_) if refused(&err) && !pending_refusal(&err) => return self.melt_failed(op, &c, err),
                    // The request may still be on its way (over Tor): the coins stay with the
                    // payment until a later look shows where it stands (W6).
                    _ => return Err(format!("{err}; looked at again later")),
                },
            },
        };
        match state(&r).as_str() {
            "PAID" => self.finish_melt(op, &c, &r),
            _ if payment_proven(&r) => self.melt_proven(op, &c, &r),
            "PENDING" => Ok(json!({ "state": "pending" })),
            _ => self.melt_failed(op, &c, "the mint could not pay the invoice".into()),
        }
    }

    /// Writes down the proof of payment an answer shows, the first time one is seen (F16; 0.2.8
    /// audit #1, 0.2.9 audit F1). Called on every answer before anything acts on it.
    fn keep_proof(&self, op_id: &str, r: &Value) -> Result<(), String> {
        let Some(p) = proof_of(r) else { return Ok(()) };
        if self.proven(op_id) {
            return Ok(());
        }
        let id = op_id.to_string();
        let at = now_ms();
        self.change(move |s| {
            if let Some(OpKind::Melt { proof, proven_at, .. }) = s.ops.iter_mut().find(|o| o.id == id).map(|o| &mut o.kind) {
                if proof.is_none() {
                    *proof = Some(p);
                    *proven_at = Some(at);
                }
            }
            Ok(())
        })
    }

    /// Whether a payment's proof was ever written down.
    fn proven(&self, op_id: &str) -> bool {
        self.read(|s| s.ops.iter().any(|o| o.id == op_id && matches!(&o.kind, OpKind::Melt { proof: Some(_), .. })))
    }

    /// The mint shows a proof of payment (a preimage) but calls the payment something other than
    /// PAID (INVARIANTS F16, CDK `melt/saga` keeps such a melt pending). The invoice was paid, so
    /// the coins never come back and a move's invoice at the other mint is kept. The proof is
    /// written down before anything else (0.2.8 audit, #1), so a later answer without it changes
    /// nothing. Once the mint holds every coin as spent it is finished as paid (its change
    /// asked for); until then it stays, looked at again later, and the user may finish it as
    /// paid without the change (`finish_proven`).
    fn melt_proven(&self, op: &Op, c: &MintClient, r: &Value) -> Result<Value, String> {
        let OpKind::Melt { inputs, .. } = &op.kind else { unreachable!() };
        self.keep_proof(&op.id, r)?;
        let ys: Vec<PublicKey> = inputs.iter().filter_map(|p| p.y().ok()).collect();
        let held = "the mint shows a proof that the invoice was paid but doesn't call the payment done; the coins stay with it, looked at again later (or finish it as paid, giving up its change)";
        let states = c.check_state(ys).map_err(|_| held.to_string())?;
        if !inputs.is_empty() && states.states.len() == inputs.len() && states.states.iter().all(|s| s.state == cashu::nuts::State::Spent) {
            let mut paid = r.clone();
            paid["state"] = "PAID".into();
            if paid["payment_preimage"].is_null() {
                if let Some(p) = self.read(|s| s.ops.iter().find(|o| o.id == op.id).and_then(|o| if let OpKind::Melt { proof, .. } = &o.kind { proof.clone() } else { None })) {
                    paid["payment_preimage"] = p["payment_preimage"].clone();
                }
            }
            return self.finish_melt(op, c, &paid);
        }
        Err(held.into())
    }

    /// Whether the user may finish a proven payment by hand: only once it has waited
    /// `HAND_FINISH_AFTER_MS` since the proof was first seen, so a paid payment whose change is
    /// only a retry away isn't given up by a click (0.2.9 audit, F4). A proof written down by an
    /// older version (no time) counts as old enough.
    fn hand_finishable(kind: &OpKind, now: u64) -> bool {
        matches!(kind, OpKind::Melt { proof: Some(_), by_hand: None, proven_at, .. } if proven_at.map_or(true, |t| now.saturating_sub(t) >= HAND_FINISH_AFTER_MS))
    }

    /// The user's way out of a proven payment the mint never calls done (deviation (a) of the
    /// 0.2.8 audit): it counts as paid without waiting for its change. A move's invoice at the
    /// other mint is marked paid, so the wallet asks for those coins now. The payment itself
    /// stays (0.2.9 audit, F2/F3): its coins stay out of the wallet and out of any restore, its
    /// blank outputs keep their counters held (never reused, counted in the gap budget), and
    /// change the mint signs on them later is taken in by the normal run, which then ends it.
    pub fn finish_proven(&self, op_id: &str) -> Result<Value, String> {
        let mint = self.read(|s| s.ops.iter().find(|o| o.id == op_id).map(|o| o.mint.clone())).ok_or("no such operation")?;
        let lock = self.mint_lock(&mint);
        let g = lock.lock().unwrap();
        let id = op_id.to_string();
        let now = now_ms();
        let pays = self.change(move |s| {
            let i = s.ops.iter().position(|o| o.id == id).ok_or(ALREADY_DONE)?;
            let op = &mut s.ops[i];
            match &op.kind {
                OpKind::Melt { proof: None, .. } | OpKind::Mint { .. } | OpKind::Swap { .. } => {
                    return Err("only a payment the mint showed a proof for can be finished as paid".into());
                }
                OpKind::Melt { by_hand: Some(_), .. } => return Err("this payment was already finished as paid".into()),
                k if !Self::hand_finishable(k, now) => {
                    return Err("the mint showed its proof only a moment ago and the wallet is still asking for the change; try again in a few minutes".into());
                }
                _ => {}
            }
            let OpKind::Melt { inputs, pays, invoice, by_hand, .. } = &mut op.kind else { unreachable!() };
            *by_hand = Some(now);
            // The move's invoice is settled here, once: the payment no longer pays it.
            let pays = pays.take();
            let (spent, invoice) = (sum(inputs), invoice.clone());
            op.error = None;
            let (m, unit, app) = (op.mint.clone(), op.unit.clone(), op.app.clone());
            if let Some(OpKind::Mint { paid, .. }) = pays.as_ref().and_then(|t| s.ops.iter_mut().find(|o| &o.id == t)).map(|o| &mut o.kind) {
                *paid = true;
            }
            s.paid_invoices.push_back(invoice_hash(&invoice));
            while s.paid_invoices.len() > 500 {
                s.paid_invoices.pop_front();
            }
            Self::history(s, "paid", &m, &unit, spent, &app);
            Ok(pays)
        })?;
        drop(g);
        let mut v = json!({ "state": "done" });
        // A move: now the other mint's coins, outside this mint's lock (W3).
        if let Some(m) = pays {
            match self.run(&m) {
                Ok(x) => v["minted"] = x,
                Err(e) => v["mintError"] = e.into(),
            }
        }
        Ok(v)
    }

    /// The mint forgot the quote (purged, expired): the coins tell. Spent means it was paid,
    /// unspent means it wasn't; held means it still runs.
    fn melt_quote_gone(&self, op: &Op, c: &MintClient, err: String) -> Result<Value, String> {
        let OpKind::Melt { inputs, .. } = &op.kind else { unreachable!() };
        let ys: Vec<PublicKey> = inputs.iter().filter_map(|p| p.y().ok()).collect();
        let states = c.check_state(ys).map_err(|_| err.clone())?;
        if states.states.len() == inputs.len() && states.states.iter().all(|s| s.state == cashu::nuts::State::Spent) {
            return self.finish_melt(op, c, &json!({ "state": "PAID" }));
        }
        self.melt_failed(op, c, "the mint no longer knows this payment".into())
    }

    /// The invoice was not paid: the coins go back to the wallet, those still unspent.
    fn melt_failed(&self, op: &Op, c: &MintClient, err: String) -> Result<Value, String> {
        let OpKind::Melt { inputs, .. } = &op.kind else { unreachable!() };
        // A payment proven once is never failed (0.2.8 audit, #1).
        if self.proven(&op.id) {
            return self.melt_proven(op, c, &Value::Null);
        }
        let ys: Vec<PublicKey> = inputs.iter().filter_map(|p| p.y().ok()).collect();
        let states = c.check_state(ys.clone()).map_err(|_| format!("{err}; looked at again later"))?;
        if states.states.len() != inputs.len() || states.states.iter().any(|s| s.state == cashu::nuts::State::Pending) {
            return Err(format!("{err}; the coins are still held at the mint, so this is looked at again later"));
        }
        // Every coin spent: the mint took them all, which it does only for a payment it made. The
        // payment is done (its change is asked for), and a move's invoice at the other mint is
        // kept: it was paid (round 4, #10).
        if !inputs.is_empty() && states.states.iter().all(|s| s.state == cashu::nuts::State::Spent) {
            eprintln!("[cashu] the mint holds every coin of a payment as spent: treating it as paid");
            return self.finish_melt(op, c, &json!({ "state": "PAID" }));
        }
        let good: Vec<Proof> = inputs.iter().filter(|p| p.y().ok().is_some_and(|y| states.states.iter().any(|s| s.y == y && s.state == cashu::nuts::State::Unspent))).cloned().collect();
        let back = sum(&good);
        let lost = sum(inputs).saturating_sub(back);
        // Every coin unspent: nothing was paid. The blank outputs' counters are free again only
        // where the mint says it never signed them (round 2, #2; round 3, #1): CDK refuses a
        // payment whose blank outputs it signed before with "Invoice already paid or pending",
        // and giving those back would hit them again on every payment.
        let (free, collided) = if lost == 0 { self.verified_unsigned(c, &op.outputs) } else { (vec![], false) };
        self.drop_op_with(&op.id, good, None, free, collided)?;
        // A move that failed: its invoice at the other mint will never be paid (W5).
        if let OpKind::Melt { pays: Some(m), .. } = &op.kind {
            let _ = self.drop_op(m, vec![], None);
        }
        self.note_loss(op, lost);
        // Say what happened to the coins, not what should have (CW-7).
        Err(if lost == 0 {
            format!("{err}; the coins are back in the wallet")
        } else if back == 0 {
            format!("{err}, but the mint holds all {lost} {} of its coins as spent: they may be lost (see Activity)", op.unit)
        } else {
            format!("{err}; {back} {u} came back, {lost} {u} the mint holds as spent may be lost (see Activity)", u = op.unit)
        })
    }

    /// Paid: the change (signatures on our blank outputs, in their order) comes back in.
    fn finish_melt(&self, op: &Op, c: &MintClient, r: &Value) -> Result<Value, String> {
        let OpKind::Melt { inputs, pays, .. } = &op.kind else { unreachable!() };
        let given: Vec<BlindSignature> = serde_json::from_value(r["change"].clone()).unwrap_or_default();
        let refetched = given.is_empty();
        // Each signature with its blank output, and the blank outputs the mint confirms it
        // never signed (their counters are free again).
        let mut pairs: Vec<(Output, BlindSignature)>;
        let mut free: Vec<Output> = vec![];
        let mut collided = false;
        let from_restore = given.is_empty() && !op.outputs.is_empty();
        let mut hole = false;
        if from_restore {
            // The change went with a lost answer: the mint keeps the signatures (NUT-09). If it
            // can't be asked now, the payment (and its blank outputs) stays for later (W2).
            let rr = c.restore(Self::blinded(&op.outputs)?).map_err(|e| format!("paid, but the change couldn't be fetched yet ({e}); looked at again later"))?;
            if rr.outputs.len() != rr.signatures.len() || rr.outputs.len() > op.outputs.len() {
                return Err("paid, but the mint's answer about the change doesn't fit what was asked; looked at again later".into());
            }
            let by_b: BTreeMap<String, BlindSignature> = rr.outputs.iter().zip(rr.signatures).map(|(o, s)| (o.blinded_secret.to_hex(), s)).collect();
            if by_b.keys().any(|b| !op.outputs.iter().any(|o| &o.b == b)) {
                return Err("paid, but the mint answered about outputs we did not ask about; looked at again later".into());
            }
            pairs = op.outputs.iter().filter_map(|o| by_b.get(&o.b).map(|s| (o.clone(), s.clone()))).collect();
            // Change is signed on the first blank outputs, in order. Only then are the ones
            // after the last signed one known to be unsigned; an answer with a hole in it gives
            // nothing back (round 3, #6).
            let k = pairs.len();
            if op.outputs[..k].iter().all(|o| by_b.contains_key(&o.b)) {
                free = op.outputs[k..].to_vec();
            } else {
                hole = true;
            }
        } else {
            if given.len() > op.outputs.len() {
                return Err("the mint returned more change than it was asked for".into());
            }
            let k = given.len();
            pairs = op.outputs.iter().cloned().zip(given).collect();
            // The blank outputs left without change: free only once the mint says it never
            // signed them (round 3, #1).
            let rest = &op.outputs[k..];
            if !rest.is_empty() {
                let (unsigned, hit) = self.verified_unsigned(c, rest);
                collided = hit;
                if !hit {
                    free = unsigned;
                }
            }
        }
        let mut change = self.unblind_change(&op.mint, &pairs)?;
        if refetched && !change.is_empty() {
            // Change fetched again (NUT-09) is checked like any restored coin (A8; 0.2.7 audit,
            // H3): held at the mint, the payment waits; spent, it isn't taken.
            let ys: Vec<PublicKey> = change.iter().map(|p| p.y().map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
            let st = c.check_state(ys.clone()).map_err(|e| format!("paid, but where the change stands couldn't be asked yet ({e}); looked at again later"))?;
            let state_of = |y: &PublicKey| st.states.iter().find(|x| x.y == *y).map(|x| x.state);
            if ys.iter().any(|y| state_of(y).is_none()) {
                return Err("paid, but the mint didn't say where the change stands; looked at again later".into());
            }
            if ys.iter().any(|y| state_of(y) == Some(cashu::nuts::State::Pending)) {
                return Err("paid, but the change is held at the mint by a request under way; looked at again later".into());
            }
            let n = change.len();
            change = change.into_iter().zip(&ys).filter(|(_, y)| state_of(y) != Some(cashu::nuts::State::Spent)).map(|(p, _)| p).collect();
            if change.len() < n {
                eprintln!("[cashu] {} coins of a payment's change were already spent; not taking them", n - change.len());
            }
        }
        // Looked up, the change has a hole or is more than was left: some of those signatures
        // are another request's, on blank outputs this phrase made elsewhere (decision 4). Which
        // ones can't be told, so none is taken: the payment is done, the mint is marked, and a
        // restore from the phrase takes in whatever of it is really this wallet's (fuzz seed
        // 111705: it used to wait for a different answer forever).
        if from_restore && (hole || sum(&change) > sum(inputs).saturating_sub(op.amount)) {
            eprintln!("[cashu] the change found for a payment includes other requests' signatures; taking none, the mint is marked");
            change = vec![];
            pairs = vec![];
            free = vec![];
            collided = true;
        }
        let back = sum(&change);
        // Change is at most what was left of the coins after the invoice (S9): more is a mint
        // making up coins, and the payment stays until it answers properly.
        if back > sum(inputs).saturating_sub(op.amount) {
            return Err(format!("the mint's change ({back} {u}) is more than was left of the coins; not taking it, looked at again later", u = op.unit));
        }
        let cost = sum(inputs).saturating_sub(back);
        let op2 = op.clone();
        let paid_op = pays.clone();
        let by_hand = self.change(move |s| {
            if !s.ops.iter().any(|o| o.id == op2.id) {
                return Err(ALREADY_DONE.into());
            }
            // Finished by hand before: already counted as paid, its move's invoice settled then
            // (0.2.9 audit, F2); only the change comes in now.
            let by_hand = s.ops.iter().any(|o| o.id == op2.id && matches!(&o.kind, OpKind::Melt { by_hand: Some(_), .. }));
            s.ops.retain(|o| o.id != op2.id);
            if let Some(OpKind::Mint { paid, .. }) = paid_op.filter(|_| !by_hand).and_then(|m| s.ops.iter_mut().find(|o| o.id == m)).map(|o| &mut o.kind) {
                *paid = true;
            }
            if let (false, OpKind::Melt { invoice, .. }) = (by_hand, &op2.kind) {
                s.paid_invoices.push_back(invoice_hash(invoice));
                while s.paid_invoices.len() > 500 {
                    s.paid_invoices.pop_front();
                }
            }
            Self::mark_legacy(s, &op2, &change);
            // Blank outputs the mint left without change, checked unsigned: their counters are
            // free again, or zero-change payments in a row would add up to a gap (round 2, #2).
            // The others not signed for change aren't known: set aside as lost (round 4, #3).
            let used: BTreeSet<&str> = pairs.iter().map(|(o, _)| o.b.as_str()).chain(free.iter().map(|o| o.b.as_str())).collect();
            let rest: Vec<Output> = op2.outputs.iter().filter(|o| !used.contains(o.b.as_str())).cloned().collect();
            Self::give_back(s, &free);
            Self::abandon(s, &rest);
            if collided {
                Self::mark_elsewhere(s, &op2.mint);
            }
            Self::add_coins(s, &op2.mint, change)?;
            if !by_hand {
                Self::history(s, "paid", &op2.mint, &op2.unit, cost, &op2.app);
            } else if back > 0 {
                Self::history(s, "change", &op2.mint, &op2.unit, back, &op2.app);
            }
            Ok(by_hand)
        })?;
        let mut v = json!({ "state": "done", "paid": op.amount, "fee": cost.saturating_sub(op.amount), "cost": cost, "preimage": r["payment_preimage"] });
        // Moving sats: the other mint sees its invoice paid and issues the coins. `run` does
        // that once this mint's lock is released, so two opposite moves can't deadlock (W3).
        // A payment finished by hand asked for them then.
        if let (false, Some(m)) = (by_hand, pays) {
            v[RUN_AFTER] = m.clone().into();
        }
        Ok(v)
    }

    /// Coins from the signatures on blank outputs, whatever amount each carries.
    fn unblind_change(&self, mint: &str, pairs: &[(Output, BlindSignature)]) -> Result<Vec<Proof>, String> {
        let e = self.entry(mint)?;
        let mut out = vec![];
        for (o, sig) in pairs {
            if !o.blank || sig.keyset_id.to_string() != o.keyset {
                return Err("the mint signed something we did not ask for".into());
            }
            let keys = e.keys.get(&o.keyset).ok_or("signature from an unknown keyset")?;
            let key = keys.amount_key(sig.amount).ok_or("no key for that amount")?;
            let b = PublicKey::from_hex(&o.b).map_err(|e| e.to_string())?;
            sig.verify_dleq(key, b).map_err(|e| format!("the mint's signature does not prove its key ({e}); refusing coins that could be marked"))?;
            let r = SecretKey::from_hex(&o.r).map_err(|e| e.to_string())?;
            let secret = Secret::from_str(&o.secret).map_err(|e| e.to_string())?;
            let mut p = construct_proofs(vec![sig.clone()], vec![r], vec![secret], keys).map_err(|e| e.to_string())?;
            out.push(p.remove(0));
        }
        Ok(out)
    }

    /// Moves `amount` from one mint to another: the other mint makes an invoice, this one pays
    /// it. The routing fee comes on top, from `from`. Answers both operations.
    /// The first step of moving `amount` to another mint: that mint's invoice, and what paying it
    /// from `from` costs at most (`maxCost`, fees included), to show before anything is paid.
    /// `operation` is the other mint's operation; `confirm_move` pays it (W8).
    pub fn quote_move(&self, from: &str, to: &str, unit: &str, amount: u64) -> Result<Value, String> {
        let (from, to) = (normalize(from)?, normalize(to)?);
        if from == to {
            return Err("pick two different mints".into());
        }
        self.entry(&from)?;
        self.entry(&to)?;
        let (mint_op, _) = self.prepare_mint(&to, "bolt11", unit, amount, USER)?;
        let fail = |e: String| {
            let _ = self.drop_op(&mint_op, vec![], None);
            e
        };
        let inv = self.mint_invoice(&mint_op).map_err(|e| fail(format!("{to}: {e}")))?;
        let inv = inv["request"].as_str().map(str::to_string).ok_or_else(|| fail("the receiving mint made no invoice".into()))?;
        let _ = self.change(|s| {
            if let Some(OpKind::Mint { target, .. }) = s.ops.iter_mut().find(|o| o.id == mint_op).map(|o| &mut o.kind) {
                *target = true;
            }
            Ok(())
        });
        let mut q = self.quote_invoice(&from, unit, &inv).map_err(fail)?;
        if q["amount"].as_u64() != Some(amount) {
            return Err(fail(format!("the receiving mint's invoice is for {} {unit}, not {amount}", q["amount"])));
        }
        q["operation"] = mint_op.clone().into();
        q["to"] = to.into();
        Ok(q)
    }

    /// Pays a quoted move: at most `max` (what the user saw) from `from`.
    pub fn confirm_move(&self, operation: &str, from: &str, max: u64) -> Result<String, String> {
        let (inv, unit) = self
            .read(|s| s.ops.iter().find(|o| o.id == operation).and_then(|o| match &o.kind {
                OpKind::Mint { request: Some(r), target: true, paid: false, .. } => Some((r.clone(), o.unit.clone())),
                _ => None,
            }))
            .ok_or("that move is gone; check the cost again")?;
        let (melt, _) = self.prepare_melt(from, &unit, &inv, max, Some(operation.to_string()))?;
        Ok(melt)
    }

    /// Moving without a shown quote (an older caller): the fees may be at most a few percent.
    pub fn prepare_move(&self, from: &str, to: &str, unit: &str, amount: u64) -> Result<(String, String, Value), String> {
        let q = self.quote_move(from, to, unit, amount)?;
        let op = q["operation"].as_str().unwrap_or_default().to_string();
        let cap = amount.saturating_add((amount * 3 / 100).max(20));
        match self.confirm_move(&op, from, cap) {
            Ok(melt) => Ok((melt, op, q)),
            Err(e) => {
                let _ = self.drop_op(&op, vec![], None);
                Err(e)
            }
        }
    }

    /// `add_op`, with outputs made by `make` in the same state change: if the operation can't
    /// be written down (its coins went meanwhile, …), no counters were reserved for it (round 3,
    /// #6). `make`'s outputs come after any the operation already has.
    fn add_op_with(&self, op: Op, take: &[Proof], make: impl FnOnce(&mut State) -> Result<Vec<Output>, String>) -> Result<String, String> {
        let id = op.id.clone();
        let take: Vec<String> = take.iter().map(|p| p.secret.to_string()).collect();
        let mut op = op;
        self.change(|s| {
            // Its mint may have been removed meanwhile (0.2.8 audit, #7).
            if !s.mints.contains_key(&op.mint) {
                return Err("unknown mint".into());
            }
            let made = make(s)?;
            op.outputs.extend(made);
            Self::attach(s, &mut op.outputs);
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
        if app != USER && self.refused_lately(app) >= MAX_REFUSED {
            return Err("the mint refused too many tokens from this app lately; try again later".into());
        }
        let t = Token::from_str(token.trim()).map_err(|e| format!("not a Cashu token: {e}"))?;
        let mut mint = normalize(&t.mint_url().map_err(|e| e.to_string())?.to_string())?;
        let unit = t.unit().map(|u| u.to_string()).unwrap_or_else(|| "sat".into());
        if self.read(|s| !s.mints.contains_key(&mint)) {
            if !allow_new_mint {
                return Err(format!("this wallet does not use the mint {mint}; add it first"));
            }
            // The same mint under another address the wallet uses already: taken in there.
            mint = self.add_mint_as(&mint, auto_route(&mint)?, true)?["mint"].as_str().ok_or("no mint")?.to_string();
        }
        self.ensure_scanned(&mint)?;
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
        // INVARIANTS A3/decision 9: a coin that carries a DLEQ proof must prove its key (an
        // incomplete one doesn't even parse). Tokens without them are taken (this wallet's own
        // tokens and nutshell's leave them out; the swap right after has the mint check every
        // coin), see INVARIANTS decision 9.
        {
            let e = self.entry(&mint)?;
            for p in proofs.iter().filter(|p| p.dleq.is_some()) {
                let keys = e.keys.get(&p.keyset_id.to_string()).ok_or("the token names a keyset the mint doesn't show")?;
                let key = keys.amount_key(p.amount).ok_or("the token has a coin of an amount the mint has no key for")?;
                p.verify_dleq(key).map_err(|e| format!("a coin of the token doesn't prove the mint's key ({e}); not taking it"))?;
            }
        }
        let keyset = self.active_keyset(&mint, &unit, &iso)?;
        let total = sum(&proofs);
        let fee = fee(&self.entry(&mint)?.keysets, &proofs);
        if total <= fee {
            return Err("the token is worth less than the mint's fee".into());
        }
        // A token an app hands in makes at most 64 outputs (powers of two): fewer counters at
        // stake if the mint refuses it (round 2, #2).
        let amounts = if app == USER { split(total - fee) } else { binary(total - fee) };
        let refused = if app == USER { 0 } else { self.refused_lately(app) };
        let op = Op {
            id: random_id(),
            mint,
            unit,
            amount: total - fee,
            outputs: vec![],
            kind: OpKind::Swap { inputs: proofs, purpose: purpose.into(), settles },
            app: app.into(),
            grant,
            created_at: now_ms(),
            error: None,
        };
        self.add_op_with(op, &[], |s| {
            // The app's tokens under way count against its refusals too: started together, they
            // could otherwise all be refused before the first refusal is counted (round 3, #2).
            if app != USER {
                let under_way = s.ops.iter().filter(|o| o.app == app && matches!(&o.kind, OpKind::Swap { .. })).count();
                if refused + under_way >= MAX_REFUSED {
                    return Err("busy: this app has too many tokens under way or refused lately; try again later".into());
                }
            }
            Self::make_outputs(s, keyset, &amounts, false, app)
        })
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
        // No invoice while the phrase is due to be looked up here: a paid one couldn't be
        // minted until the lookup succeeds (round 6, #2).
        let mint_url = mint.clone();
        self.ensure_scanned(&mint_url)?;
        let iso = random_id();
        // The unit must exist; the outputs themselves are made once the quote is paid.
        self.active_keyset(&mint, unit, &iso)?;
        let lock = SecretKey::generate();
        let op = Op {
            id: random_id(),
            mint,
            unit: unit.into(),
            amount,
            outputs: vec![],
            kind: OpKind::Mint { method: method.into(), lock: lock.to_secret_hex(), quote: None, request: None, extra: Value::Null, expiry: None, paid: false, target: false, due: None, quote_at: None },
            app: app.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        let pubkey = lock.public_key().to_hex();
        let who = app.to_string();
        // An app has at most a few unpaid top-ups open at once (round 4, #7).
        let id = self.add_op_with(op, &[], |s| {
            if who != USER {
                let open = s.ops.iter().filter(|o| o.app == who && o.outputs.is_empty() && matches!(&o.kind, OpKind::Mint { paid: false, .. })).count();
                if open >= MAX_APP_QUOTES {
                    return Err("busy: this app has too many top-ups waiting to be paid; try again later".into());
                }
            }
            Ok(vec![])
        })?;
        Ok((id, pubkey))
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
            e.pending.insert(token.clone(), Pending { amount: value, unit: unit.clone(), app: app.into(), grant: Some(grant.into()), at: now, secrets: secrets.clone() });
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
                    Self::retire_pending(e, token);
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
        // Coins covering the amount and the mint's fee for spending them (the fee grows with
        // the number of coins, so pick again until it's covered).
        let mut want = amount;
        let mut coins: Vec<Proof> = vec![];
        for _ in 0..8 {
            let chosen = pick(&mine, want).ok_or("not enough in the wallet")?;
            coins = chosen.iter().map(|&i| mine[i].clone()).collect();
            let f = fee(&e.keysets, &coins);
            if sum(&coins) >= amount.saturating_add(f) {
                break;
            }
            want = amount.saturating_add(f);
        }
        if sum(&coins) == amount && fee(&e.keysets, &coins) == 0 {
            let token = encode(&mint, unit, &coins)?;
            self.change(|s| {
                let e = s.mints.get_mut(&mint).ok_or("unknown mint")?;
                let secrets: Vec<String> = coins.iter().map(|p| p.secret.to_string()).collect();
                // The coins picked may have been spent meanwhile (round 2, #4).
                let before = e.proofs.len();
                e.proofs.retain(|p| !secrets.contains(&p.secret.to_string()));
                if before - e.proofs.len() != coins.len() {
                    return Err("those coins are no longer in the wallet; try again".into());
                }
                e.pending.insert(token.clone(), Pending { amount, unit: unit.into(), app: USER.into(), grant: None, at: now_ms(), secrets: secrets.clone() });
                Self::history(s, "sent", &mint, unit, amount, USER);
                Ok(())
            })?;
            return Ok(json!({ "token": token, "amount": amount, "state": "done" }));
        }
        // New outputs are needed from here: a lookup due at this mint comes first. Coins handed
        // over as they are (above) need none, so a pending lookup doesn't block them (round 5, #1).
        self.ensure_scanned(&mint)?;
        let iso = random_id();
        let keyset = self.active_keyset(&mint, unit, &iso)?;
        let fee = fee(&self.entry(&mint)?.keysets, &coins);
        let total = sum(&coins);
        if total < amount + fee {
            return Err("not enough in the wallet to cover the mint's fee".into());
        }
        let op = Op {
            id: random_id(),
            mint,
            unit: unit.into(),
            amount,
            outputs: vec![],
            kind: OpKind::Swap { inputs: coins.clone(), purpose: "send".into(), settles: None },
            app: USER.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        // Both sets of outputs in one reservation, in the change that writes the operation down
        // (round 3, #6).
        let mut amounts = binary(amount);
        let n_send = amounts.len();
        amounts.extend(split(total - amount - fee));
        let id = self.add_op_with(op, &coins, |s| {
            let mut outs = Self::make_outputs(s, keyset, &amounts, false, USER)?;
            outs.iter_mut().take(n_send).for_each(|o| o.send = true);
            Ok(outs)
        })?;
        let v = self.run(&id)?;
        // A send that ends without a token sent nothing (its coins were spent elsewhere): that
        // is an error, never "done" (round 4, #11).
        if v["token"].as_str().is_none() {
            return Err(if v["alreadySpent"] == true { "the coins picked had been spent elsewhere; nothing was sent".to_string() } else { "the send made no token; nothing was sent".to_string() });
        }
        Ok(v)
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
        let fits = |g: &Grant| {
            if choices.is_empty() {
                g.mint == mint
            } else {
                choices.contains(&g.mint)
            }
        };
        let period = Period::parse(period).ok_or("period: day, week, month or total")?;
        if limit == 0 || limit > MAX_LIMIT {
            return Err("limit out of range".into());
        }
        let reason = clean_text(reason, MAX_REASON);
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
            // A move quoted but never paid: its invoice is ours alone, nobody else pays it.
            let day = now_ms().saturating_sub(crate::grants::DAY_MS);
            let paying: Vec<String> = s.ops.iter().filter_map(|o| if let OpKind::Melt { pays: Some(m), .. } = &o.kind { Some(m.clone()) } else { None }).collect();
            s.ops.retain(|o| !(matches!(&o.kind, OpKind::Mint { target: true, paid: false, .. }) && o.created_at < day && !paying.contains(&o.id)));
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
        let now = now_ms();
        self.read(|s| {
            let mints: Vec<Value> = s
                .mints
                .values()
                .map(|e| {
                    let pending: Vec<Value> = e.pending.iter().map(|(t, p)| json!({ "token": t, "amount": p.amount, "unit": p.unit, "app": p.app, "at": p.at })).collect();
                    // INVARIANTS decision 10: the soonest final expiry (s) of a keyset this wallet
                    // holds coins of: after it the mint may forget them. A warning only.
                    let expires = e.keysets.iter().filter(|k| e.proofs.iter().any(|p| p.keyset_id == k.id)).filter_map(|k| k.final_expiry).min();
                    json!({ "url": e.url, "name": e.name, "route": e.route, "balances": Self::balances(e), "coins": e.proofs.len(), "pending": pending, "units": e.keysets.iter().filter(|k| k.active).map(|k| k.unit.to_string()).collect::<Vec<_>>(), "notice": e.notice, "canSkip": e.notice.is_some() && Self::stuck(s, e), "elsewhere": e.elsewhere, "held": sum(&e.held), "finalExpiry": expires })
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
                    json!({ "id": o.id, "kind": kind, "mint": o.mint, "unit": o.unit, "amount": o.amount, "app": o.app, "error": o.error, "request": request, "createdAt": o.created_at, "proven": matches!(&o.kind, OpKind::Melt { proof: Some(_), .. }), "byHand": matches!(&o.kind, OpKind::Melt { by_hand: Some(_), .. }), "canFinish": Self::hand_finishable(&o.kind, now) })
                })
                .collect();
            json!({ "mints": mints, "grants": s.grants, "operations": ops, "history": s.history.iter().take(100).collect::<Vec<_>>(), "backup": Self::backup_view(s) })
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
    /// way, swaps whose answer got lost, and coins another mint already paid for (not invoices
    /// waiting for somebody to pay them).
    pub fn retryable(&self) -> Vec<String> {
        self.read(|s| s.ops.iter().filter(|o| matches!(&o.kind, OpKind::Melt { .. } | OpKind::Swap { .. } | OpKind::Mint { paid: true, .. })).map(|o| o.id.clone()).collect())
    }

    pub fn op_owner(&self, id: &str) -> Option<String> {
        self.read(|s| s.ops.iter().find(|o| o.id == id).map(|o| o.app.clone()))
    }

    /// The keyset ids a mint shows, for an app that compares them with what others see.
    pub fn keyset_ids(&self, mint: &str) -> Result<Vec<String>, String> {
        let mint = normalize(mint)?;
        Ok(self.entry(&mint)?.keysets.iter().filter(|k| k.active).map(|k| k.id.to_string()).collect())
    }

    // ---- backup and restore (NUT-13 / NUT-09) ------------------------------------------------

    /// For the user's overview: whether the phrase still needs writing down, and how much the
    /// phrase can't restore (coins from before it existed).
    fn backup_view(s: &State) -> Value {
        let (mut coins, mut amount) = (0u64, BTreeMap::<String, u64>::new());
        for e in s.mints.values() {
            for p in e.proofs.iter().filter(|p| s.legacy.contains(&p.secret.to_string())) {
                coins += 1;
                let unit = e.keysets.iter().find(|k| k.id == p.keyset_id).map(|k| k.unit.to_string()).unwrap_or_else(|| "?".into());
                *amount.entry(unit).or_default() += u64::from(p.amount);
            }
        }
        let seed = s.seed.as_ref();
        json!({
            "needed": seed.is_none_or(|x| !x.confirmed),
            "source": seed.map(|x| x.source),
            "createdAt": seed.map(|x| x.created_at),
            "legacyCoins": coins,
            "legacyAmount": amount,
        })
    }

    /// The recovery phrase, for the user to write down. Only on the user's explicit request.
    pub fn backup_phrase(&self) -> Result<Value, String> {
        self.read(|s| {
            let seed = s.seed.as_ref().ok_or("the wallet has no seed")?;
            let words = seed.words.clone().ok_or("this wallet's seed is kept by its source, not as words")?;
            Ok(json!({ "words": words, "source": seed.source, "createdAt": seed.created_at }))
        })
    }

    /// The user says they wrote the phrase down (or takes that back).
    pub fn phrase_confirmed(&self, confirmed: bool) -> Result<(), String> {
        self.change(|s| {
            s.seed.as_mut().ok_or("the wallet has no seed")?.confirmed = confirmed;
            Ok(())
        })
    }

    /// Swaps the coins made before the phrase existed for coins derived from it, at every mint
    /// (each swap costs that mint's input fee). Answers per mint what was swapped.
    pub fn make_restorable(&self) -> Result<Value, String> {
        let todo: Vec<(String, String, Vec<Proof>)> = self.read(|s| {
            let mut v = vec![];
            for e in s.mints.values() {
                let mut by_unit: BTreeMap<String, Vec<Proof>> = BTreeMap::new();
                for p in e.proofs.iter().filter(|p| s.legacy.contains(&p.secret.to_string())) {
                    if let Some(k) = e.keysets.iter().find(|k| k.id == p.keyset_id) {
                        by_unit.entry(k.unit.to_string()).or_default().push(p.clone());
                    }
                }
                v.extend(by_unit.into_iter().map(|(u, ps)| (e.url.clone(), u, ps)));
            }
            v
        });
        let mut out = vec![];
        for (mint, unit, coins) in todo {
            let r = (|| -> Result<Value, String> {
                self.ensure_scanned(&mint)?;
                let iso = random_id();
                let keyset = self.active_keyset(&mint, &unit, &iso)?;
                let total = sum(&coins);
                let fee = fee(&self.entry(&mint)?.keysets, &coins);
                if total <= fee {
                    return Err("worth less than the mint's fee".into());
                }
                let op = Op {
                    id: random_id(),
                    mint: mint.clone(),
                    unit: unit.clone(),
                    amount: total - fee,
                    outputs: vec![],
                    kind: OpKind::Swap { inputs: coins.clone(), purpose: "restorable".into(), settles: None },
                    app: USER.into(),
                    grant: None,
                    created_at: now_ms(),
                    error: None,
                };
                let amounts = split(total - fee);
                let id = self.add_op_with(op, &coins, |s| Self::make_outputs(s, keyset, &amounts, false, USER))?;
                self.run(&id)
            })();
            out.push(match r {
                Ok(v) => json!({ "mint": mint, "unit": unit, "ok": true, "amount": v["amount"] }),
                Err(e) => json!({ "mint": mint, "unit": unit, "ok": false, "error": e }),
            });
        }
        self.prune_legacy()?;
        Ok(json!({ "mints": out }))
    }

    /// Forgets legacy marks of coins the wallet no longer has anywhere.
    fn prune_legacy(&self) -> Result<(), String> {
        self.change(|s| {
            let have = Self::all_secrets(s);
            s.legacy.retain(|x| have.contains(x));
            Ok(())
        })
    }

    /// Restores the coins of a recovery phrase from `mints` (NUT-09): every keyset of each
    /// mint, active or not, scanned in batches until `RESTORE_GAP_BATCHES` come back empty; each
    /// coin's signature proven (DLEQ), then only coins the mint says are unspent kept (NUT-07),
    /// and none the wallet already accounts for. The phrase becomes this wallet's. Refused while
    /// the wallet holds coins, unless `force` (they stay, but this phrase can't restore them).
    /// One restore at a time; no new coins are made while it runs. A mint named here that
    /// had none of the phrase's coins isn't added to the wallet.
    pub fn restore_from_phrase(&self, words: &str, mints: &[String], force: bool) -> Result<Value, String> {
        let new = SeedInfo::from_words(words, now_ms())?;
        let seed = new.bytes()?;
        let busy = self.read(|s| s.mints.values().any(|e| !e.proofs.is_empty() || !e.pending.is_empty()) || !s.ops.is_empty());
        if busy && !force {
            return Err("this wallet already holds coins; restoring a phrase into it needs a confirmation".into());
        }
        let mut list: Vec<String> = vec![];
        for m in mints {
            let m = normalize(m)?;
            if !list.contains(&m) {
                list.push(m);
            }
        }
        if list.is_empty() {
            return Err("name the mints to look at: the phrase doesn't say which ones it was used with".into());
        }
        if list.len() > MAX_CHOICES {
            return Err(format!("name at most {MAX_CHOICES} mints at a time"));
        }
        let before: BTreeSet<String> = self.read(|s| s.mints.keys().cloned().collect());
        // The phrase becomes the wallet's first: whatever is found below is derived from it, and
        // so is every coin made after. The same phrase again keeps its counters. The restore
        // flag is set in the same change, under the lock outputs are made under (round 2, #3).
        self.change(|s| {
            if s.restoring {
                return Err("a restore is already running".into());
            }
            let same = s.seed.as_ref().is_some_and(|x| x.seed == new.seed);
            if !same {
                // Everything the wallet holds or has under way came from the old seed (reviewer #6).
                let all = Self::all_secrets(s);
                s.legacy.extend(all);
                s.counters.clear();
                s.spare.clear();
                s.lost.clear();
                s.scan_floor.clear();
                s.scan_pos.clear();
                s.scanned.clear();
                s.seed = Some(new.clone());
            } else if let Some(x) = s.seed.as_mut() {
                x.confirmed = true;
            }
            s.restoring = true;
            Ok(())
        })?;
        let _done = Restoring(&self.s);
        let mut out = vec![];
        for mint in list {
            let lock = self.mint_lock(&mint);
            let _g = lock.lock().unwrap();
            let r = self.restore_mint(&mint, &seed);
            let credited = r.as_ref().ok().and_then(|v| v["restored"].as_object().map(|o| o.values().filter_map(Value::as_u64).sum::<u64>())).unwrap_or(0);
            // A mint the user only named, where nothing was found, isn't kept (GUI c).
            let mut kept = true;
            if !before.contains(&mint) && credited == 0 {
                let _ = self.change(|s| {
                    let empty = s.mints.get(&mint).is_some_and(|e| e.proofs.is_empty() && e.pending.is_empty()) && !s.ops.iter().any(|o| o.mint == mint);
                    if empty {
                        s.mints.remove(&mint);
                        s.scanned.remove(&mint);
                        // Nothing of its lookup is kept either: a floor left behind would block
                        // the same keysets under another address (round 6, #6).
                        s.scan_floor.remove(&mint);
                        s.scan_pos.remove(&mint);
                        kept = false;
                    }
                    Ok(())
                });
            }
            out.push(match r {
                Ok(mut v) => {
                    v["kept"] = kept.into();
                    v
                }
                Err(e) => json!({ "mint": mint, "ok": false, "error": e, "kept": kept }),
            });
        }
        Ok(json!({ "mints": out }))
    }

    /// Looks a phrase up at one mint and takes in what is found. The caller holds the mint's
    /// lock. Every batch's counters are written down before the next request, so however this
    /// ends, no counter is left behind what was looked at (S1). Bounded in keysets, requests
    /// and coins, whatever the mint answers (S4).
    fn restore_mint(&self, mint: &str, seed: &[u8; 64]) -> Result<Value, String> {
        if self.read(|s| !s.mints.contains_key(mint)) {
            // Named by the user, so a mint on the local network is allowed here.
            let route = if check_route(mint, Route::Tor).is_ok() { Route::Tor } else { Route::Direct };
            self.add_mint(mint, route)?;
        }
        let iso = random_id();
        let e = self.entry(mint)?;
        let c = MintClient::new(self.http(e.route), mint, &iso);
        let keysets = c.keysets()?;
        sane_keysets(&keysets)?;
        if keysets.is_empty() {
            return Err("the mint lists no keysets, so nothing could be looked up".into());
        }
        self.read(|s| Self::no_collision(s, mint, &keysets))?;
        if let Some(other) = self.read(|s| Self::overlap(s, mint, &keysets)) {
            return Err(Self::overlap_err(mint, &other));
        }
        if keysets.len() > RESTORE_MAX_KEYSETS {
            return Err(format!("the mint lists {} keysets, more than {RESTORE_MAX_KEYSETS}; not looking through them", keysets.len()));
        }
        let ids: Vec<String> = keysets.iter().map(|k| k.id.to_string()).collect();
        self.ensure_keys(mint, &ids, &iso)?;
        // The phrase this lookup is for. A restore of another phrase may switch the wallet's
        // seed while this runs (it doesn't wait for this mint's lock): then nothing of this
        // lookup is written down, not its counters, not its coins, not "looked up" (round 3, #5).
        let fp = self.read(|s| s.seed.as_ref().and_then(|x| x.bytes().ok().filter(|b| b == seed).map(|_| x.fingerprint())));
        let Some(fp) = fp else { return Err(PHRASE_CHANGED.into()) };
        let same_seed = |s: &State| s.seed.as_ref().map(|x| x.fingerprint()).as_ref() == Some(&fp);
        // Each keyset's counter before the lookup, written down until it ends (a lookup cut
        // short keeps the first one), and no outputs from these keysets meanwhile.
        let floors: BTreeMap<String, u32> = self.change(|s| {
            if !same_seed(s) {
                return Err(PHRASE_CHANGED.into());
            }
            Self::no_collision(s, mint, &keysets)?;
            Self::remember_keysets(s, &keysets);
            if ids.iter().any(|k| s.scanning.contains(k)) {
                return Err(LOOKING_UP.into());
            }
            let counters = s.counters.clone();
            // Never below a counter an unfinished operation of this phrase holds: after a switch
            // to another phrase and back, the counters were cleared, but those operations'
            // outputs still wait for the mint's answer (round 4, #9).
            let held: BTreeMap<String, u32> = ids.iter().map(|k| (k.clone(), Self::held_counters(s, k, &fp).last().map_or(0, |c| c + 1))).collect();
            let f = s.scan_floor.entry(mint.to_string()).or_default();
            for k in &ids {
                let v = f.entry(k.clone()).or_insert_with(|| counters.get(k).copied().unwrap_or(0));
                *v = (*v).max(held[k]);
            }
            let out = f.clone();
            s.scanning.extend(ids.iter().cloned());
            Ok(out)
        })?;
        let _scan = Scanning(&self.s, ids.clone());
        let e = self.entry(mint)?;
        // Where an earlier lookup of this phrase that didn't finish got to: it goes on from
        // there (round 5, #1).
        let mut pos: BTreeMap<String, KeysetPos> = self.read(|s| s.scan_pos.get(mint).filter(|p| p.fp == fp).map(|p| p.keysets.clone()).unwrap_or_default());
        pos.retain(|k, _| ids.contains(k));
        // Where this run began per keyset: what it saw signed is known only from there.
        let start: BTreeMap<String, u32> = ids.iter().map(|k| (k.clone(), pos.get(k).map_or(0, |p| p.from))).collect();
        // Secrets of tokens handed out at this mint: spent ones are forgotten as the lookup sees them.
        let gone: BTreeSet<String> = e.gone.iter().flat_map(|g| g.secrets.iter().cloned()).collect();
        // Per keyset: every counter the mint has a signature for, from where this run began.
        let mut signed_at: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let (mut requests, mut found, mut kept, mut held) = (0u32, 0usize, 0usize, 0usize);
        let mut got: BTreeMap<String, u64> = BTreeMap::new();
        let max_requests = self.max_requests.load(Ordering::Relaxed);
        let run_at = now_ms();
        for k in &keysets {
            let kid = k.id.to_string();
            let keys = e.keys.get(&kid).ok_or("the mint did not send a keyset's keys")?;
            let mut p = pos.get(&kid).cloned().unwrap_or_default();
            while !p.done && p.empty < RESTORE_GAP_BATCHES {
                if requests >= max_requests {
                    return Err(format!("stopped after {requests} requests to this mint; the lookup goes on from there next time"));
                }
                requests += 1;
                let mut msgs = vec![];
                let mut by_b: BTreeMap<String, (Secret, SecretKey, PublicKey, u32)> = BTreeMap::new();
                for counter in p.from..p.from.saturating_add(RESTORE_BATCH) {
                    let (secret, r) = derive(seed, k.id, counter)?;
                    let (b, r) = blind_message(&secret.to_bytes(), Some(r)).map_err(|e| e.to_string())?;
                    by_b.insert(b.to_hex(), (secret, r, b, counter));
                    msgs.push(BlindedMessage::new(Amount::ZERO, k.id, b));
                }
                let rr = c.restore(msgs)?;
                if rr.outputs.len() != rr.signatures.len() || rr.outputs.len() > RESTORE_BATCH as usize {
                    return Err("the mint's restore answer doesn't fit what was asked".into());
                }
                let mut batch: Vec<Proof> = vec![];
                for (o, sig) in rr.outputs.iter().zip(rr.signatures) {
                    let bh = o.blinded_secret.to_hex();
                    let Some((secret, r, b, counter)) = by_b.get(&bh) else {
                        return Err("the mint answered for outputs we did not ask about".into());
                    };
                    if !seen.insert(bh) {
                        continue;
                    }
                    if sig.keyset_id != k.id {
                        return Err("the mint signed with another keyset than asked".into());
                    }
                    let key = keys.amount_key(sig.amount).ok_or("no key for that amount")?;
                    sig.verify_dleq(key, *b).map_err(|e| format!("the mint's signature does not prove its key ({e}); refusing coins that could be marked"))?;
                    let mut pr = construct_proofs(vec![sig], vec![r.clone()], vec![secret.clone()], keys).map_err(|e| e.to_string())?;
                    batch.push(pr.remove(0));
                    p.signed_to = p.signed_to.max(counter + 1);
                    signed_at.entry(kid.clone()).or_default().insert(*counter);
                }
                found += batch.len();
                // Whether they are spent is asked batch by batch: only unspent coins are kept,
                // and only they count toward a cap; a wallet that signed many coins over its
                // life is looked up all the same (round 5, #1). Coins held in a payment under
                // way at the mint are counted: they come back to a later lookup if it fails.
                let mut unspent: Vec<Proof> = vec![];
                let mut pending: Vec<Proof> = vec![];
                let mut spent: BTreeSet<String> = BTreeSet::new();
                if !batch.is_empty() {
                    // What the mint signed is written down before asking about the coins: if
                    // that fails, the counter is already past it. The batch itself is asked
                    // again next time.
                    let (hw, sig_to, at) = (p.from.saturating_add(RESTORE_BATCH), p.signed_to, p.clone());
                    self.change(|s| {
                        if !same_seed(s) {
                            return Err(PHRASE_CHANGED.into());
                        }
                        let cn = s.counters.entry(kid.clone()).or_insert(0);
                        *cn = (*cn).max(hw);
                        let sp = s.scan_pos.entry(mint.to_string()).or_default();
                        if sp.fp != fp {
                            *sp = ScanPos { fp: fp.clone(), ..Default::default() };
                        }
                        let kp = sp.keysets.entry(kid.clone()).or_insert_with(|| KeysetPos { signed_to: 0, ..at.clone() });
                        kp.signed_to = kp.signed_to.max(sig_to);
                        Ok(())
                    })?;
                    let ys: Vec<PublicKey> = batch.iter().map(|p| p.y().map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
                    let st = c.check_state(ys.clone())?;
                    for (pr, y) in batch.iter().zip(&ys) {
                        match st.states.iter().find(|x| x.y == *y).map(|x| x.state) {
                            Some(cashu::nuts::State::Unspent) => unspent.push(pr.clone()),
                            Some(cashu::nuts::State::Pending) => pending.push(pr.clone()),
                            Some(cashu::nuts::State::Spent) => {
                                let sec = pr.secret.to_string();
                                if gone.contains(&sec) {
                                    spent.insert(sec);
                                }
                            }
                            Some(_) => {}
                            None => return Err("the mint didn't say whether some of the coins are spent; restore it again".into()),
                        }
                    }
                }
                p.empty = if batch.is_empty() { p.empty + 1 } else { 0 };
                p.from = p.from.saturating_add(RESTORE_BATCH);
                if p.empty >= RESTORE_GAP_BATCHES {
                    p.done = true;
                }
                // Written down before the next request: the counter goes past what was looked
                // at, the coins found unspent are taken in (each at most once, none the wallet
                // already accounts for: S2), and where the lookup got to is kept.
                let unit = k.unit.to_string();
                let pw = p.clone();
                let mut credited = 0u64;
                let mut n_kept = 0usize;
                self.change(|s| {
                    if !same_seed(s) {
                        return Err(PHRASE_CHANGED.into());
                    }
                    let cn = s.counters.entry(kid.clone()).or_insert(0);
                    *cn = (*cn).max(pw.from);
                    let mut have = Self::all_secrets(s);
                    let e = s.mints.get_mut(mint).ok_or("unknown mint")?;
                    for pr in &unspent {
                        if have.insert(pr.secret.to_string()) {
                            credited = credited.saturating_add(u64::from(pr.amount));
                            n_kept += 1;
                            e.proofs.push(pr.clone());
                        }
                    }
                    // Held at the mint (a payment under way): kept aside, not credited (A8).
                    for pr in &pending {
                        if have.insert(pr.secret.to_string()) {
                            e.held.push(pr.clone());
                        }
                    }
                    // Handed-out tokens the mint now says are spent were redeemed: forgotten (round 4, #6).
                    if !spent.is_empty() {
                        for g in e.gone.iter_mut() {
                            g.secrets.retain(|x| !spent.contains(x));
                        }
                        e.gone.retain(|g| !g.secrets.is_empty());
                    }
                    if credited > 0 {
                        // One line per lookup and unit in the activity, however many batches.
                        match s.history.front_mut() {
                            Some(h) if h.kind == "restored" && h.mint == mint && h.unit == unit && h.at >= run_at => h.amount = h.amount.saturating_add(credited),
                            _ => Self::history(s, "restored", mint, &unit, credited, USER),
                        }
                    }
                    let sp = s.scan_pos.entry(mint.to_string()).or_default();
                    if sp.fp != fp {
                        *sp = ScanPos { fp: fp.clone(), ..Default::default() };
                    }
                    sp.keysets.insert(kid.clone(), pw);
                    Ok(())
                })?;
                if credited > 0 {
                    *got.entry(k.unit.to_string()).or_default() += credited;
                }
                held += pending.len();
                kept += n_kept;
                if kept > RESTORE_MAX_UNSPENT {
                    return Err(format!("the mint answered with more than {RESTORE_MAX_UNSPENT} unspent coins in one go; the lookup goes on from there next time"));
                }
            }
            pos.insert(kid, p);
        }
        self.change(|s| {
            if !same_seed(s) {
                return Err(PHRASE_CHANGED.into());
            }
            // The lookup ran to its end: each keyset's counter goes to one past the last counter
            // the mint signed, not to where the lookup stopped (that is a whole gap further, so
            // coins made after would sit past what the next restore looks at; round 2, #1). Never
            // below where it was before the lookup (`floors`: counters up to there may belong to
            // outputs of operations still under way).
            //
            // From where this run began up to that, the lookup asked about every counter: each one
            // the mint never signed and no unfinished operation holds is free again, wherever it
            // came from (given back, lost, abandoned by an older version). No outputs were made
            // from these keysets meanwhile, and no operation at this mint ran (its lock is held),
            // so none is on its way. The pool is rebuilt from that, and lost counters there are
            // settled (round 3, #4; round 4, #3). Below where this run began (an earlier run that
            // didn't finish) nothing is freed: what it saw signed isn't known here (round 5, #1).
            for k in &ids {
                let floor = floors.get(k).copied().unwrap_or(0);
                let kp = pos.get(k).cloned().unwrap_or_default();
                let next = kp.signed_to.max(floor);
                let lim = next.min(kp.from);
                let low = start.get(k).copied().unwrap_or(0).min(lim);
                // A reserved counter the mint signed is used up: no longer at risk of reuse.
                if let (Some(sig), Some(r)) = (signed_at.get(k), s.reserved.counters.get_mut(&fp).and_then(|m| m.get_mut(k))) {
                    r.retain(|n| !sig.contains(n));
                }
                if let Some(m) = s.reserved.counters.get_mut(&fp) {
                    m.retain(|_, v| !v.is_empty());
                }
                s.reserved.counters.retain(|_, m| !m.is_empty());
                let held: BTreeSet<u32> = Self::held_counters(s, k, &fp).into_iter().collect();
                // An unfinished operation's output that doesn't say its counter (older versions)
                // could be any of them: nothing is freed then (round 5, low).
                let uncounted = Self::uncounted(s, k);
                let sig = signed_at.get(k);
                let mut free: BTreeSet<u32> = BTreeSet::new();
                if !uncounted {
                    for n in (low..lim).rev() {
                        if free.len() >= SPARE_MAX {
                            break;
                        }
                        if !held.contains(&n) && !sig.is_some_and(|x| x.contains(&n)) {
                            free.insert(n);
                        }
                    }
                }
                // Outside what was asked in this run, given-back counters stay as they were.
                if let Some(sp) = s.spare.get(k) {
                    free.extend(sp.iter().copied().filter(|n| (*n < low || *n >= lim) && *n < next));
                }
                if let Some(l) = s.lost.get_mut(k) {
                    l.retain(|n| *n < low || *n >= lim);
                    if l.is_empty() {
                        s.lost.remove(k);
                    }
                }
                // The pool counts as at stake (guarantee 3): never rebuilt past what
                // `MAX_UNSETTLED` leaves next to held and lost counters. The highest are kept;
                // the others stay unused, as the mint already sees them (0.2.7 audit).
                let room = MAX_UNSETTLED.saturating_sub(held.len() + s.lost.get(k).map_or(0, |l| l.len()));
                while free.len() > room {
                    free.pop_first();
                }
                if free.is_empty() {
                    s.spare.remove(k);
                } else {
                    s.spare.insert(k.clone(), free);
                }
                let next = if uncounted { next.max(s.counters.get(k).copied().unwrap_or(0)) } else { next };
                s.counters.insert(k.clone(), next);
                Self::compact_with(s, k, false);
            }
            s.scan_floor.remove(mint);
            s.scan_pos.remove(mint);
            s.scanned.insert(mint.to_string());
            if let Some(e) = s.mints.get_mut(mint) {
                // The counters are past everything the phrase signed here now (decision 4).
                if e.elsewhere || e.notice.as_deref().is_some_and(|n| n.starts_with(LOOKUP_NOTICE) || n.starts_with(RESTORE_FAIL_NOTICE)) {
                    e.notice = None;
                }
                e.elsewhere = false;
            }
            Ok(())
        })?;
        let counters: BTreeMap<String, u32> = self.read(|s| ids.iter().map(|k| (k.clone(), s.counters.get(k).copied().unwrap_or(0))).collect());
        let scanned_to: BTreeMap<String, u32> = pos.iter().map(|(k, p)| (k.clone(), p.from)).collect();
        Ok(json!({ "mint": mint, "ok": true, "found": found, "unspent": kept, "held": held, "restored": got, "scannedTo": scanned_to, "counters": counters }))
    }

    /// Whether an unfinished operation of the current seed has an output of keyset `k` that
    /// doesn't say its counter (written by an older version).
    fn uncounted(s: &State, k: &str) -> bool {
        s.ops.iter().flat_map(|o| &o.outputs).any(|o| o.keyset == k && o.det && o.counter.is_none())
    }

    /// The user's way out of a mint whose phrase lookup keeps failing, whose earlier outputs
    /// can't be asked about (round 6, #2), or where the phrase turned out to be in use on another
    /// device (`elsewhere`, INVARIANTS decision 4). It asks the mint (NUT-09 restore only: no coin
    /// states, no DLEQ) which counters from the keyset's current one on it signed, until
    /// `RESTORE_GAP_BATCHES` empty batches in a row, and moves the counter one past the highest
    /// (never lower: C2). Coins found are not taken in (a restore does that); the lookup due,
    /// given-back and lost counters of the mint's keysets are let go of. The mint's lock is held
    /// throughout.
    pub fn skip_ahead(&self, mint: &str) -> Result<Value, String> {
        let mint = normalize(mint)?;
        if self.read(|s| s.restoring) {
            return Err(RESTORING.into());
        }
        let lock = self.mint_lock(&mint);
        let _g = lock.lock().unwrap();
        let e = self.entry(&mint)?;
        let (seed, fp) = self.read(|s| s.seed.as_ref().ok_or("the wallet has no seed".to_string()).and_then(|x| Ok((x.bytes()?, x.fingerprint()))))?;
        if e.keysets.len() > RESTORE_MAX_KEYSETS {
            return Err(format!("the mint lists more than {RESTORE_MAX_KEYSETS} keysets"));
        }
        let c = MintClient::new(self.http(e.route), &mint, &random_id());
        let start: BTreeMap<String, u32> = self.read(|s| {
            e.keysets.iter().map(|k| {
                let k = k.id.to_string();
                let floor = s.scan_floor.get(&mint).and_then(|f| f.get(&k)).copied();
                let cn = s.counters.get(&k).copied().unwrap_or(0);
                (k, floor.map_or(cn, |f| f.min(cn)))
            }).collect()
        });
        let mut signed_to: BTreeMap<String, u32> = BTreeMap::new();
        let mut requests = 0u32;
        let max = self.max_requests.load(Ordering::SeqCst);
        for (k, &from0) in &start {
            let id = Id::from_str(k).map_err(|e| e.to_string())?;
            let (mut from, mut empty, mut top) = (from0, 0u32, 0u32);
            while empty < RESTORE_GAP_BATCHES {
                if requests >= max {
                    return Err("the mint needs more requests than one go allows; nothing was changed, try again".into());
                }
                requests += 1;
                let mut by_b: BTreeMap<String, u32> = BTreeMap::new();
                let mut msgs = vec![];
                for n in from..from.saturating_add(RESTORE_BATCH) {
                    let (secret, r) = derive(&seed, id, n)?;
                    let (b, _) = blind_message(&secret.to_bytes(), Some(r)).map_err(|e| e.to_string())?;
                    by_b.insert(b.to_hex(), n);
                    msgs.push(BlindedMessage::new(Amount::ZERO, id, b));
                }
                let rr = c.restore(msgs).map_err(|err| format!("the mint couldn't be asked ({err}); nothing was changed, try again"))?;
                if rr.outputs.len() != rr.signatures.len() || rr.outputs.len() > RESTORE_BATCH as usize {
                    return Err("the mint's restore answer doesn't fit what was asked".into());
                }
                let mut any = false;
                for o in &rr.outputs {
                    let n = *by_b.get(&o.blinded_secret.to_hex()).ok_or("the mint answered for outputs we did not ask about")?;
                    top = top.max(n + 1);
                    any = true;
                }
                empty = if any { 0 } else { empty + 1 };
                from = from.saturating_add(RESTORE_BATCH);
            }
            signed_to.insert(k.clone(), top);
        }
        let out = self.change(|s| {
            if s.seed.as_ref().map(|x| x.fingerprint()).as_ref() != Some(&fp) {
                return Err(PHRASE_CHANGED.to_string());
            }
            let mut to = BTreeMap::new();
            for k in start.keys() {
                let floor = s.scan_floor.get(&mint).and_then(|f| f.get(k)).copied().unwrap_or(0);
                let held = Self::held_counters(s, k, &fp).last().map_or(0, |c| c + 1);
                let base = s.counters.get(k).copied().unwrap_or(0).max(floor).max(held);
                let next = base.max(signed_to.get(k).copied().unwrap_or(0));
                s.counters.insert(k.clone(), next);
                s.spare.remove(k);
                s.lost.remove(k);
                to.insert(k.clone(), next);
            }
            s.scan_floor.remove(&mint);
            s.scan_pos.remove(&mint);
            s.scanned.insert(mint.clone());
            if let Some(e) = s.mints.get_mut(&mint) {
                e.notice = None;
                e.elsewhere = false;
            }
            Ok(to)
        })?;
        eprintln!("[cashu] skipped ahead at {mint}, past the signed counters");
        Ok(json!({ "mint": mint, "counters": out }))
    }
}

/// Counters asked about per restore request.
pub const RESTORE_BATCH: u32 = 100;
/// Empty batches in a row that end a keyset's scan: 500 counters, more than two of the largest
/// single operations (`SPLIT_MOST` + 7 + 64 + 64 for a send), so a failed operation's unused
/// counters don't hide the coins after them (S3).
pub const RESTORE_GAP_BATCHES: u32 = 5;
pub const RESTORE_MAX_KEYSETS: usize = 32;
/// Requests to one mint per lookup run; a lookup that needs more goes on next time (round 5, #1).
pub const RESTORE_MAX_REQUESTS: u32 = 2000;
/// Unspent coins one lookup run takes in at most; spent ones aren't counted (round 5, #1).
pub const RESTORE_MAX_UNSPENT: usize = 20_000;
/// How a notice about failing restore requests begins.
const RESTORE_FAIL_NOTICE: &str = "the mint's restore requests fail";
/// How a notice about a lookup begins.
/// INVARIANTS decision 4.
pub const ELSEWHERE_NOTICE: &str = "this wallet's recovery phrase is in use on another device at this mint (the mint had signed coins this wallet had just made). One device per phrase is supported: use Skip ahead on the mint to go on here, or restore from the phrase";
#[cfg(test)]
thread_local! {
    pub(crate) static MARKED_AT: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

const LOOKUP_NOTICE: &str = "the recovery phrase couldn't be looked up at this mint";

#[cfg(test)]
#[path = "regress.rs"]
mod regress;
#[cfg(test)]
#[path = "fuzz.rs"]
mod fuzz;

#[cfg(test)]
#[path = "regress_live.rs"]
mod regress_live;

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

    #[test]
    fn a_mint_is_added_by_itself_only_through_tor_and_never_locally() {
        for ok in ["https://mint.minibits.cash/Bitcoin", "https://cashu.cz", "http://abcdefghij.onion", "https://mint.example:8443/x"] {
            assert_eq!(auto_route(ok), Ok(Route::Tor), "{ok}");
        }
        for bad in [
            "http://127.0.0.1:3338", "https://127.0.0.1", "https://localhost", "https://localhost.", "https://foo.localhost",
            "https://169.254.169.254", "https://10.1.2.3", "https://192.168.1.10:3338", "https://100.64.0.1",
            "https://[::1]", "https://[fd00::1]:3338", "https://[::ffff:127.0.0.1]", "https://0.0.0.0", "https://mint",
            "https://printer.local", "https://metadata.google.internal", "https://nas.lan", "https://user@mint.example",
            "http://mint.example",
        ] {
            assert!(auto_route(bad).is_err(), "{bad}");
        }
    }

    struct Count(std::sync::Mutex<usize>);
    impl Http for Count {
        fn send(&self, _m: &str, _u: &str, _b: Option<&[u8]>, _i: &str) -> Result<(u16, Vec<u8>), String> {
            *self.0.lock().unwrap() += 1;
            Err("offline".into())
        }
    }

    #[test]
    fn a_token_from_a_local_mint_is_refused_without_a_request() {
        let d = tempfile::tempdir().unwrap();
        let net = Arc::new(Count(std::sync::Mutex::new(0)));
        let w = Wallet::open(d.path().join("w.json"), net.clone(), net.clone(), Arc::new(|_: &str| {})).unwrap();
        let p: Proof = serde_json::from_value(json!({ "amount": 8, "id": "009a1f293253e41e", "secret": "s1", "C": G })).unwrap();
        for mint in ["http://127.0.0.1:3338", "http://169.254.169.254", "http://192.168.1.5:3338"] {
            let t = encode(mint, "sat", std::slice::from_ref(&p)).unwrap();
            let e = w.receive(&t, USER, true, "receive", None, None).unwrap_err();
            assert!(e.contains("Add it by hand"), "{e}");
        }
        assert_eq!(*net.0.lock().unwrap(), 0, "no request may reach a local address");
    }

    const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    #[cfg(unix)]
    #[test]
    fn an_interrupted_save_is_dropped_and_modes_are_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("data");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let f = dir.join("wallet.json");
        let open = || Wallet::open(f.clone(), Arc::new(NoNet), Arc::new(NoNet), Arc::new(|_: &str| {})).unwrap();
        let w = open();
        w.request_grant("app", "https://cashu.cz", "sat", 10, "day", "x").unwrap();
        drop(w);
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        // A newer state written in full but never renamed (a crash at the rename) was never
        // reported done, so nothing acted on it: it is dropped (0.2.9 audit, F5).
        let mut st: State = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        st.grants[0].reason = "newer".into();
        std::fs::write(dir.join("wallet.tmp"), serde_json::to_vec(&st).unwrap()).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let w = open();
        assert_eq!(w.read(|s| s.grants[0].reason.clone()), "x");
        assert!(!dir.join("wallet.tmp").exists());
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        drop(w);
        // A torn one is dropped the same way.
        std::fs::write(dir.join("wallet.tmp"), b"{\"version\":1,\"mi").unwrap();
        assert_eq!(open().read(|s| s.grants[0].reason.clone()), "x");
        assert!(!dir.join("wallet.tmp").exists());
    }

    #[test]
    fn a_hostile_fee_neither_overflows_nor_counts_past_the_cap() {
        let ks: Vec<KeySetInfo> = serde_json::from_value(json!([{ "id": "009a1f293253e41e", "unit": "sat", "active": true, "input_fee_ppk": u64::MAX }])).unwrap();
        assert!(sane_keysets(&ks).is_err());
        let p: Proof = serde_json::from_value(json!({ "amount": 8, "id": "009a1f293253e41e", "secret": "s1", "C": G })).unwrap();
        assert_eq!(fee(&ks, &vec![p.clone(); 3]), 30);
        let mut big = p.clone();
        big.amount = cashu::Amount::from(u64::MAX);
        assert_eq!(sum(&[big.clone(), big]), u64::MAX);
    }

    #[test]
    fn a_paid_destination_is_retried_by_itself() {
        let d = tempfile::tempdir().unwrap();
        let w = Wallet::open(d.path().join("w.json"), Arc::new(NoNet), Arc::new(NoNet), Arc::new(|_: &str| {})).unwrap();
        let op = |id: &str, paid: bool| Op {
            id: id.into(),
            mint: "https://cashu.cz".into(),
            unit: "sat".into(),
            amount: 100,
            outputs: vec![],
            kind: OpKind::Mint { method: "bolt11".into(), lock: String::new(), quote: Some("q".into()), request: None, extra: Value::Null, expiry: None, paid, target: false, due: None, quote_at: None },
            app: USER.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        w.change(|s| {
            s.ops.push(op("waiting", false));
            s.ops.push(op("owed", true));
            Ok(())
        })
        .unwrap();
        assert_eq!(w.retryable(), vec!["owed".to_string()]);
    }

    /// A mint that says every coin asked about is spent.
    struct AllSpent;
    impl Http for AllSpent {
        fn send(&self, _m: &str, _u: &str, b: Option<&[u8]>, _i: &str) -> Result<(u16, Vec<u8>), String> {
            let v: Value = serde_json::from_slice(b.unwrap_or_default()).unwrap_or_default();
            let states: Vec<Value> = v["Ys"].as_array().into_iter().flatten().map(|y| json!({ "Y": y, "state": "SPENT", "witness": null })).collect();
            Ok((200, serde_json::to_vec(&json!({ "states": states })).unwrap()))
        }
    }

    /// Round 4, #10: a payment the mint calls failed but whose coins it all holds as spent was
    /// paid (a mint answering in an older format, say): it is finished as paid, not lost.
    #[test]
    fn a_failed_payment_whose_coins_were_all_spent_is_paid() {
        let d = tempfile::tempdir().unwrap();
        let w = Wallet::open(d.path().join("w.json"), Arc::new(AllSpent), Arc::new(AllSpent), Arc::new(|_: &str| {})).unwrap();
        let p = |s: &str| -> Proof { serde_json::from_value(json!({ "amount": 8, "id": "009a1f293253e41e", "secret": s, "C": G })).unwrap() };
        let op = Op {
            id: "m".into(),
            mint: "https://cashu.cz".into(),
            unit: "sat".into(),
            amount: 10,
            outputs: vec![],
            kind: OpKind::Melt { invoice: "lnbc".into(), quote: "q".into(), reserve: 2, inputs: vec![p("a"), p("b")], pays: None, proof: None, proven_at: None, by_hand: None },
            app: USER.into(),
            grant: None,
            created_at: now_ms(),
            error: None,
        };
        w.change(|s| {
            s.mints.insert("https://cashu.cz".into(), MintEntry { url: "https://cashu.cz".into(), route: Route::Tor, name: None, keysets: vec![], keys: BTreeMap::new(), proofs: vec![], pending: BTreeMap::new(), added_at: 0, keysets_at: 0, gone: vec![], auto: false, notice: None, elsewhere: false, held: vec![] });
            s.ops.push(op.clone());
            Ok(())
        })
        .unwrap();
        let c = MintClient::new(&AllSpent, "https://cashu.cz", "i");
        let v = w.melt_failed(&op, &c, "not paid".into()).unwrap();
        assert_eq!(v["state"], "done", "{v}");
        assert!(w.read(|s| s.ops.is_empty() && s.history.front().is_some_and(|h| h.kind == "paid")));
    }

    fn plain_wallet() -> (tempfile::TempDir, Wallet) {
        let d = tempfile::tempdir().unwrap();
        let w = Wallet::open(d.path().join("w.json"), Arc::new(NoNet), Arc::new(NoNet), Arc::new(|_: &str| {})).unwrap();
        w.change(|s| {
            s.mints.insert("https://cashu.cz".into(), MintEntry { url: "https://cashu.cz".into(), route: Route::Tor, name: None, keysets: vec![], keys: BTreeMap::new(), proofs: vec![], pending: BTreeMap::new(), added_at: 0, keysets_at: 0, gone: vec![], auto: false, notice: None, elsewhere: false, held: vec![] });
            Ok(())
        })
        .unwrap();
        (d, w)
    }

    #[test]
    fn a_new_wallet_has_a_phrase_to_back_up() {
        let (_d, w) = plain_wallet();
        let b = w.overview()["backup"].clone();
        assert_eq!(b["needed"], true);
        assert_eq!(b["source"], "phrase");
        assert_eq!(w.backup_phrase().unwrap()["words"].as_str().unwrap().split(' ').count(), 12);
        w.phrase_confirmed(true).unwrap();
        assert_eq!(w.overview()["backup"]["needed"], false);
    }

    #[test]
    fn outputs_come_from_the_seed_and_never_reuse_a_counter() {
        let (d, w) = plain_wallet();
        let id = Id::from_str("009a1f293253e41e").unwrap();
        let a = w.outputs(id, &[1, 2, 4], false).unwrap();
        let b = w.outputs(id, &[8], false).unwrap();
        let seed = w.read(|s| s.seed.clone().unwrap().bytes().unwrap());
        for (i, o) in a.iter().chain(&b).enumerate() {
            assert!(o.det);
            assert_eq!(o.secret, derive(&seed, id, i as u32).unwrap().0.to_string());
        }
        // the counter is on disk before the outputs exist
        drop(w);
        let w = Wallet::open(d.path().join("w.json"), Arc::new(NoNet), Arc::new(NoNet), Arc::new(|_: &str| {})).unwrap();
        assert_eq!(w.read(|s| s.counters["009a1f293253e41e"]), 4);
        assert_eq!(w.read(|s| s.seed.clone().unwrap().seed), hex::encode(seed));
    }

    #[test]
    fn an_old_wallet_gets_a_phrase_and_its_coins_are_marked_unrestorable() {
        let d = tempfile::tempdir().unwrap();
        let ks: KeySetInfo = serde_json::from_value(json!({ "id": "009a1f293253e41e", "unit": "sat", "active": true, "input_fee_ppk": 0 })).unwrap();
        let p: Proof = serde_json::from_value(json!({ "amount": 8, "id": "009a1f293253e41e", "secret": "old", "C": G })).unwrap();
        let old = json!({ "version": 1, "mints": { "https://cashu.cz": { "url": "https://cashu.cz", "route": "tor", "name": null, "keysets": [ks], "keys": {}, "proofs": [p], "pending": {}, "addedAt": 0 } }, "ops": [], "grants": [], "history": [] });
        std::fs::write(d.path().join("w.json"), old.to_string()).unwrap();
        let w = Wallet::open(d.path().join("w.json"), Arc::new(NoNet), Arc::new(NoNet), Arc::new(|_: &str| {})).unwrap();
        let b = w.overview()["backup"].clone();
        assert_eq!(b["needed"], true);
        assert_eq!(b["legacyCoins"], 1);
        assert_eq!(b["legacyAmount"]["sat"], 8);
        // the phrase is written down at once, not made again on the next start
        let words = w.backup_phrase().unwrap()["words"].clone();
        drop(w);
        let w = Wallet::open(d.path().join("w.json"), Arc::new(NoNet), Arc::new(NoNet), Arc::new(|_: &str| {})).unwrap();
        assert_eq!(w.backup_phrase().unwrap()["words"], words);
    }

    #[test]
    fn restore_needs_mints_and_care_with_a_full_wallet() {
        let (_d, w) = plain_wallet();
        let words = "half depart obvious quality work element tank gorilla view sugar picture humble";
        assert!(w.restore_from_phrase(words, &[], false).unwrap_err().contains("mints"));
        let p: Proof = serde_json::from_value(json!({ "amount": 8, "id": "009a1f293253e41e", "secret": "s1", "C": G })).unwrap();
        w.change(|s| {
            s.mints.get_mut("https://cashu.cz").unwrap().proofs.push(p);
            Ok(())
        })
        .unwrap();
        assert!(w.restore_from_phrase(words, &["https://cashu.cz".into()], false).unwrap_err().contains("confirmation"));
        assert!(w.restore_from_phrase("half depart", &["https://cashu.cz".into()], true).is_err());
    }

    fn op_of(id: &str, kind: OpKind) -> Op {
        Op { id: id.into(), mint: "https://cashu.cz".into(), unit: "sat".into(), amount: 8, outputs: vec![], kind, app: USER.into(), grant: None, created_at: now_ms(), error: None }
    }

    #[test]
    fn an_operation_finished_twice_credits_once() {
        let (_d, w) = plain_wallet();
        let p: Proof = serde_json::from_value(json!({ "amount": 8, "id": "009a1f293253e41e", "secret": "s1", "C": G })).unwrap();
        let op = op_of("sw", OpKind::Swap { inputs: vec![], purpose: "receive".into(), settles: None });
        w.change(|s| {
            s.ops.push(op.clone());
            Ok(())
        })
        .unwrap();
        w.finish(&op, vec![(p.clone(), false)]).unwrap();
        // A stale copy (the background loop racing a job) finishes it again.
        assert_eq!(w.finish(&op, vec![(p, false)]).unwrap_err(), ALREADY_DONE);
        assert_eq!(w.read(|s| s.mints["https://cashu.cz"].proofs.len()), 1);
        assert_eq!(w.run("sw").unwrap_err(), "no such operation");
    }

    #[test]
    fn an_invoice_is_not_paid_twice() {
        let (_d, w) = plain_wallet();
        let melt = op_of("m", OpKind::Melt { invoice: "lnbc1x".into(), quote: "q".into(), reserve: 1, inputs: vec![], pays: None, proof: None, proven_at: None, by_hand: None });
        w.change(|s| {
            s.ops.push(melt);
            s.paid_invoices.push_back(invoice_hash("lnbc1done"));
            Ok(())
        })
        .unwrap();
        assert!(w.read(|s| invoice_used(s, "lnbc1x")).unwrap().contains("already being paid"));
        assert!(w.read(|s| invoice_used(s, "lnbc1done")).unwrap().contains("already paid"));
        assert!(w.read(|s| invoice_used(s, "lnbc1new")).is_none());
        assert!(w.quote_invoice("https://cashu.cz", "sat", "lightning:LNBC1DONE").unwrap_err().contains("already paid"));
    }

    #[test]
    fn an_unpaid_move_is_dropped_after_a_day_unless_a_payment_runs() {
        let (_d, w) = plain_wallet();
        let target = |id: &str| {
            let mut o = op_of(id, OpKind::Mint { method: "bolt11".into(), lock: String::new(), quote: Some("q".into()), request: Some("lnbc".into()), extra: Value::Null, expiry: None, paid: false, target: true, due: None, quote_at: None });
            o.created_at = 1;
            o
        };
        w.change(|s| {
            s.ops.push(target("old"));
            s.ops.push(target("paying"));
            s.ops.push(op_of("m", OpKind::Melt { invoice: "lnbc2".into(), quote: "q".into(), reserve: 1, inputs: vec![], pays: Some("paying".into()), proof: None, proven_at: None, by_hand: None }));
            let mut topup = target("topup");
            if let OpKind::Mint { target, .. } = &mut topup.kind {
                *target = false;
            }
            s.ops.push(topup);
            Ok(())
        })
        .unwrap();
        w.prune();
        let left: Vec<String> = w.read(|s| s.ops.iter().map(|o| o.id.clone()).collect());
        assert_eq!(left, vec!["paying", "m", "topup"]);
    }
}
