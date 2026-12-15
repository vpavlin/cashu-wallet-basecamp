//! A mint's HTTP API (NUT-01..09), over whichever [`Http`] the wallet chose for that mint.

use cashu::nuts::{
    BlindSignature, BlindedMessage, CheckStateRequest, CheckStateResponse, KeySet, KeySetInfo, KeysResponse, KeysetResponse,
    MintRequest, MintResponse, Proofs, PublicKey, RestoreRequest, RestoreResponse, SwapRequest, SwapResponse,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::http::Http;

pub struct MintClient<'a> {
    pub http: &'a dyn Http,
    /// The mint's base URL without a trailing slash.
    pub url: String,
    pub isolation: String,
}

/// A mint's refusal, with its own error text when it sent one.
fn refusal(status: u16, body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let detail = v["detail"].as_str().or(v["error"].as_str()).map(str::to_string).unwrap_or_else(|| String::from_utf8_lossy(body).chars().take(200).collect());
    match v["code"].as_u64() {
        Some(code) => format!("the mint refused ({status}): {detail} (code {code})"),
        None => format!("the mint refused ({status}): {detail}"),
    }
}

impl<'a> MintClient<'a> {
    pub fn new(http: &'a dyn Http, url: &str, isolation: &str) -> Self {
        MintClient { http, url: url.trim_end_matches('/').to_string(), isolation: isolation.to_string() }
    }

    fn call<T: DeserializeOwned>(&self, method: &str, path: &str, body: Option<Value>) -> Result<T, String> {
        let bytes = body.map(|b| b.to_string().into_bytes());
        let (status, out) = self.http.send(method, &format!("{}{}", self.url, path), bytes.as_deref(), &self.isolation)?;
        if !(200..300).contains(&status) {
            return Err(refusal(status, &out));
        }
        serde_json::from_slice(&out).map_err(|e| format!("the mint's answer to {path}: {e}"))
    }

    pub fn info(&self) -> Result<Value, String> {
        self.call("GET", "/v1/info", None)
    }

    pub fn keysets(&self) -> Result<Vec<KeySetInfo>, String> {
        Ok(self.call::<KeysetResponse>("GET", "/v1/keysets", None)?.keysets)
    }

    /// A keyset's keys, checked against its id: a mint can't hand one wallet keys of its own.
    pub fn keys(&self, id: &str) -> Result<KeySet, String> {
        let r: KeysResponse = self.call("GET", &format!("/v1/keys/{id}"), None)?;
        let ks = r.keysets.into_iter().find(|k| k.id.to_string() == id).ok_or("the mint did not send that keyset")?;
        ks.verify_id().map_err(|e| format!("keyset {id} does not match its keys: {e}"))?;
        Ok(ks)
    }

    /// A quote for minting; `method` is bolt11, a custom method such as an allowance, etc.
    /// `lock` is the NUT-20 key the quote is locked to. `extra` merges into the request.
    pub fn mint_quote(&self, method: &str, amount: u64, unit: &str, lock: &PublicKey, extra: &Value) -> Result<Value, String> {
        let mut body = serde_json::json!({ "amount": amount, "unit": unit, "pubkey": lock.to_hex() });
        if let Value::Object(m) = extra {
            for (k, v) in m {
                if !["amount", "unit", "pubkey"].contains(&k.as_str()) {
                    body[k] = v.clone();
                }
            }
        }
        self.call("POST", &format!("/v1/mint/quote/{method}"), Some(body))
    }

    pub fn mint_quote_state(&self, method: &str, quote: &str) -> Result<Value, String> {
        self.call("GET", &format!("/v1/mint/quote/{method}/{quote}"), None)
    }

    pub fn mint(&self, method: &str, req: &MintRequest<String>) -> Result<Vec<BlindSignature>, String> {
        let r: MintResponse = self.call("POST", &format!("/v1/mint/{method}"), Some(serde_json::to_value(req).map_err(|e| e.to_string())?))?;
        Ok(r.signatures)
    }

    pub fn swap(&self, inputs: Proofs, outputs: Vec<BlindedMessage>) -> Result<Vec<BlindSignature>, String> {
        let req = SwapRequest::new(inputs, outputs);
        let r: SwapResponse = self.call("POST", "/v1/swap", Some(serde_json::to_value(&req).map_err(|e| e.to_string())?))?;
        Ok(r.signatures)
    }

    /// NUT-09: the signatures the mint already gave for these outputs (a reply that got lost).
    pub fn restore(&self, outputs: Vec<BlindedMessage>) -> Result<RestoreResponse, String> {
        self.call("POST", "/v1/restore", Some(serde_json::to_value(RestoreRequest { outputs }).map_err(|e| e.to_string())?))
    }

    /// NUT-05: what paying a bolt11 invoice with this mint's coins costs.
    pub fn melt_quote(&self, request: &str, unit: &str) -> Result<Value, String> {
        self.call("POST", "/v1/melt/quote/bolt11", Some(serde_json::json!({ "request": request, "unit": unit })))
    }

    pub fn melt_quote_state(&self, quote: &str) -> Result<Value, String> {
        self.call("GET", &format!("/v1/melt/quote/bolt11/{quote}"), None)
    }

    /// Pays the quote's invoice with `inputs`; `outputs` (blank, NUT-08) take back what the
    /// routing fee didn't use. Answers the quote's state, with `change` once paid.
    pub fn melt(&self, quote: &str, inputs: &Proofs, outputs: Vec<BlindedMessage>) -> Result<Value, String> {
        let body = serde_json::json!({ "quote": quote, "inputs": inputs, "outputs": outputs });
        self.call("POST", "/v1/melt/bolt11", Some(body))
    }

    /// NUT-07: whether coins are spent, by their Y = hash_to_curve(secret).
    pub fn check_state(&self, ys: Vec<PublicKey>) -> Result<CheckStateResponse, String> {
        self.call("POST", "/v1/checkstate", Some(serde_json::to_value(CheckStateRequest { ys }).map_err(|e| e.to_string())?))
    }
}

/// Paid, for any method: bolt11's `state`, the custom methods' `amount_paid`, or the older
/// `paid: true` (round 5, #4).
pub fn quote_paid(q: &Value, amount: u64) -> bool {
    matches!(q["state"].as_str(), Some("PAID") | Some("ISSUED")) || q["amount_paid"].as_u64().is_some_and(|p| p >= amount) || q["paid"].as_bool() == Some(true) || q["issued"].as_bool() == Some(true)
}

/// Already turned into coins (a mint call whose answer we lost).
pub fn quote_issued(q: &Value, amount: u64) -> bool {
    q["state"].as_str() == Some("ISSUED") || q["amount_issued"].as_u64().is_some_and(|p| p >= amount) || q["issued"].as_bool() == Some(true)
}

/// The mint says explicitly that nobody paid the quote: bolt11's `UNPAID`, or the older
/// `paid: false`. Anything else (no answer, a state we don't know, something paid, a custom
/// method's `amount_paid: 0`, which only says "nothing yet") is not taken as unpaid (round 5,
/// #4; round 6, #1).
/// Something paid into it (`amount_paid` above 0) wins over a stale or partial `UNPAID`
/// (0.2.7 audit, H2).
pub fn quote_unpaid(q: &Value) -> bool {
    if q["issued"].as_bool() == Some(true) || q["paid"].as_bool() == Some(true) || q["amount_issued"].as_u64().is_some_and(|x| x > 0) || q["amount_paid"].as_u64().is_some_and(|x| x > 0) {
        return false;
    }
    match q["state"].as_str() {
        Some(st) => st == "UNPAID",
        None => q["paid"].as_bool() == Some(false),
    }
}

/// Nothing paid into the quote so far (a custom method's `amount_paid: 0` too). Only for a
/// mint the user forces out: it may still be paid later.
pub fn quote_nothing_paid(q: &Value) -> bool {
    if q["amount_paid"].as_u64().is_some_and(|x| x > 0) {
        return false;
    }
    quote_unpaid(q) || (q["state"].is_null() && q["paid"].is_null() && q["amount_paid"].as_u64() == Some(0) && q["amount_issued"].as_u64().unwrap_or(0) == 0)
}

/// The mint shows proof that a melt's invoice was paid: a bolt11 preimage, or a NUT-05
/// `payment_proof` (INVARIANTS F16). Whatever its `state` says, such a payment is never failed.
pub fn payment_proven(v: &Value) -> bool {
    proof_of(v).is_some()
}

/// The proof of payment a melt answer carries, if any: a non-empty preimage string, or a
/// non-empty `payment_proof` (string or object). `false`, `0`, `""`, `[]` are no proof
/// (0.2.8 audit, #6).
pub fn proof_of(v: &Value) -> Option<Value> {
    let set = |x: &Value| match x {
        Value::String(s) => !s.trim().is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => false,
    };
    let (pre, pp) = (&v["payment_preimage"], &v["payment_proof"]);
    if !set(pre) && !set(pp) {
        return None;
    }
    let mut out = serde_json::Map::new();
    if set(pre) {
        out.insert("payment_preimage".into(), pre.clone());
    }
    if set(pp) {
        out.insert("payment_proof".into(), pp.clone());
    }
    Some(Value::Object(out))
}
