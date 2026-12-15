//! Logos glue for `cashu_wallet_module` (rust-first, `concurrency: "single"`: each reply goes
//! to its caller alone). Replies are JSON strings, `{ ok, ... }` or `{ ok: false, error }`.
//!
//! Who may do what, by the caller the host names:
//! - the user (the wallet's own view, `cashu_wallet_ui`, or a caller callers.json admits):
//!   everything;
//! - any other module: ask for a grant, spend within an approved grant, settle or take back
//!   what it spent, mint into the wallet at a mint it has a grant for, hand the wallet a
//!   token (deposit), and read its own grants. Never the balance or anybody else's grants.
//!
//! Anything that talks to a mint runs as a job: the call answers `{ ok, job }` at once and
//! `job(id)` tells the result. Mints are reached through tor_module unless the user chose a
//! direct connection for a mint on the local network.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use logos_rust_sdk::{AboutToUnload, LogosCaller, Shutdown};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::grants::GrantState;
use crate::http::{Direct, Http};
use crate::wallet::{normalize, now_ms, random_id, Route, Wallet, USER};

/// The wallet's own view.
pub const UI: &str = "cashu_wallet_ui";
/// Payment methods an app may mint by (INVARIANTS decision 8).
pub const APP_MINT_METHODS: [&str; 2] = ["bolt11", "allowance"];
/// Payment methods the user mints by (INVARIANTS decision 8): Lightning.
pub const USER_MINT_METHODS: [&str; 1] = ["bolt11"];
/// The wallet app's backend module (Basecamp runs a view's backend as `<app>_backend` and lets
/// only that view call it), which forwards the view's calls here.
pub const UI_BACKEND: &str = "cashu_wallet_ui_backend";

pub trait CashuWalletModule: Send + Sync + 'static {
    /// The user: `{ ok, mints: [{ url, name, route, balances, coins, pending, units }], grants,
    /// operations, history }`. An app: `{ ok, grants: [its own, with what is left], pending }`.
    fn status(&self) -> String;
    /// Adds a mint (or changes its route: `tor` or `direct`) and loads its keysets. The user
    /// only. A job.
    fn add_mint(&self, url: String, route: String) -> String;
    /// Forgets a mint; refused while it holds coins unless `force`, and while an operation or a
    /// possibly paid invoice there isn't finished. The user only. A job.
    fn remove_mint(&self, url: String, force: bool) -> String;
    /// Moves a mint's counters past what this wallet's phrase signed there (or far ahead when
    /// the mint can't say), so a mint whose phrase lookup keeps failing takes new operations
    /// again. The user only. A job: `{ mint, counters, jumped }`.
    fn skip_ahead(&self, url: String) -> String;
    /// Finishes a payment the mint showed a proof of payment for but never calls done: paid,
    /// without its change. The user only. A job: `{ state }`.
    fn finish_proven(&self, op: String) -> String;
    /// Takes in a Cashu token (swapped for fresh coins). Any module; an app only at a mint the
    /// wallet already uses. A job: `{ amount }`.
    fn receive(&self, token: String) -> String;
    /// Makes a token worth exactly `amount`. The user only. A job: `{ token, amount }`.
    fn send(&self, mint: String, unit: String, amount: i64) -> String;
    /// An app asks to spend up to `limit` in `unit` at `mint` per `period` (day, week, month,
    /// total); `reason` is shown to the user as the app's words. `{ ok, grant: { id, state } }`.
    fn request_grant(&self, mint: String, unit: String, limit: i64, period: String, reason: String) -> String;
    /// The user decides: `approve`, `deny` or `revoke`.
    fn decide_grant(&self, grant: String, decision: String) -> String;
    /// The user approves a grant at the mint they picked among the app's choices.
    fn approve_grant(&self, grant: String, mint: String) -> String;
    /// Coins worth at least `amount` (overpaying as little as it can) as a token, without
    /// contacting the mint, under the caller's grant. `{ ok, token, amount, left }`.
    fn spend(&self, grant: String, amount: i64) -> String;
    /// The caller is done with a token it spent; `change` (a token, or empty) comes back in.
    /// `{ ok }`, or `{ ok, job }` when there is change to swap.
    fn settle(&self, token: String, change: String) -> String;
    /// Takes back the coins of a token the caller spent but never used. A job.
    ///
    /// Nothing here reaches a mint on the calling thread: a reply from tor_module arrives on
    /// this module's thread, so every mint call runs in a job.
    fn reclaim(&self, token: String) -> String;
    /// Prepares minting `amount` in `unit` with a payment method (bolt11, or a custom one such
    /// as an allowance), locked to a fresh key. A job: `{ operation, lock }`. The user, or an
    /// app with a grant at that mint.
    fn prepare_mint(&self, mint: String, method: String, unit: String, amount: i64) -> String;
    /// Asks the mint for the quote, with `extra` (a JSON object the method needs, merged into
    /// the quote request), and mints once paid. A job: `{ state: done, amount }` or
    /// `{ state: unpaid, request }` (pay it, then call again).
    fn start_mint(&self, operation: String, extra: String) -> String;
    /// `{ ok, state: running }`, then `{ ok, state: done, result }` or `{ ok, state: failed,
    /// error }`. The module that started the job alone may ask.
    fn job(&self, job: String) -> String;
    /// The mint's active keyset ids, as this wallet sees them. Any module.
    fn keysets(&self, mint: String) -> String;
    /// What paying a Lightning invoice from `mint` would cost. The user only. A job:
    /// `{ amount, feeReserve, expiry }`.
    fn quote_invoice(&self, mint: String, unit: String, invoice: String) -> String;
    /// Pays a Lightning invoice with coins from `mint`, costing at most `max` with the routing
    /// fee. The user only. A job: `{ state: done, paid, fee }` or `{ state: pending }`.
    fn pay_invoice(&self, mint: String, unit: String, invoice: String, max: i64) -> String;
    /// Moves `amount` to another mint of this wallet over Lightning (the routing fee on top,
    /// from `from`). The user only. A job: `{ state, paid, fee, minted }`.
    fn move_sats(&self, from: String, to: String, unit: String, amount: i64) -> String;
    /// Looks at a waiting operation again now. The user only. A job.
    fn retry(&self, operation: String) -> String;
    /// Step one of a move: the other mint's invoice for `amount` and what paying it from `from`
    /// costs at most. The user only. A job: `{ operation, amount, feeReserve, inputFee, maxCost }`.
    fn quote_move(&self, from: String, to: String, unit: String, amount: i64) -> String;
    /// Step two: pays the quoted move `operation` from `from`, costing at most `max`. The user
    /// only. A job, like move_sats.
    fn confirm_move(&self, operation: String, from: String, max: i64) -> String;
    /// The recovery phrase, to show the user once they asked to see it. The user only.
    /// `{ ok, words, source, createdAt }`. `status().backup.needed` says whether it's written down.
    fn backup_phrase(&self) -> String;
    /// The user wrote the phrase down (or not). The user only.
    fn phrase_confirmed(&self, confirmed: bool) -> String;
    /// Restores the coins of a recovery phrase from `mints` (a JSON array of mint URLs: the
    /// phrase doesn't say which mints it was used with). Refused while the wallet holds coins
    /// unless `force`. The user only. A job: `{ mints: [{ mint, ok, restored, held, kept | error }] }`.
    fn restore_from_phrase(&self, words: String, mints: String, force: bool) -> String;
    /// Swaps coins made before the phrase existed for coins it can restore (each mint keeps its
    /// input fee). The user only. A job: `{ mints: [{ mint, unit, ok, amount | error }] }`.
    fn make_restorable(&self) -> String;

    fn on_context_ready(&self, _ctx: &RustModuleContext) {}
}

#[allow(dead_code)] // Read by logos-lidl-gen, which generates the emitters.
pub trait CashuWalletModuleEvents {
    /// Something the user sees changed (`what`: wallet, grants). No amounts, no tokens.
    fn changed(&self, what: String);
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/provider_gen.rs"));

/// Callers admitted as the user beyond the view, for tests: callers.json in the module's
/// directory, `{ "modules": [...], "allowHost": true }`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Callers {
    #[serde(default)]
    modules: Vec<String>,
    #[serde(default)]
    allow_host: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Who {
    User,
    App(String),
    Nobody,
}

#[derive(Clone)]
struct Job {
    owner: String,
    state: &'static str,
    result: Value,
    error: Option<String>,
    at: u64,
}

#[derive(Default)]
pub struct CashuWalletModuleImpl {
    wallet: OnceLock<Arc<Wallet>>,
    callers: std::sync::Mutex<Callers>,
    jobs: Arc<std::sync::Mutex<HashMap<String, Job>>>,
}

fn err(e: &str) -> String {
    json!({ "ok": false, "error": e }).to_string()
}

fn ok(mut v: Value) -> String {
    if !v.is_object() {
        v = json!({ "result": v });
    }
    v["ok"] = true.into();
    v.to_string()
}

fn amount(a: i64) -> Result<u64, String> {
    if a <= 0 {
        return Err("amount must be positive".into());
    }
    Ok(a as u64)
}

impl CashuWalletModuleImpl {
    /// Who is calling, read on the dispatching thread.
    fn who(&self) -> Who {
        let c = self.callers.lock().unwrap();
        match logos_rust_sdk::current_caller() {
            LogosCaller::Module { name, .. } if name == UI || name == UI_BACKEND || c.modules.contains(&name) => Who::User,
            LogosCaller::Module { name, .. } if !name.is_empty() && name != USER => Who::App(name),
            LogosCaller::Derived { parent, .. } if parent == UI => Who::User,
            LogosCaller::HostAnchor if c.allow_host => Who::User,
            other => {
                eprintln!("[cashu_wallet] refused a call from {}", other.describe_for_human());
                Who::Nobody
            }
        }
    }

    fn wallet(&self) -> Result<Arc<Wallet>, String> {
        self.wallet.get().cloned().ok_or_else(|| "the wallet is starting".to_string())
    }

    /// Runs `f` for the user only.
    fn user(&self, f: impl FnOnce(&Arc<Wallet>) -> Result<Value, String>) -> String {
        if self.who() != Who::User {
            return err("not authorized");
        }
        match self.wallet().and_then(|w| f(&w)) {
            Ok(v) => ok(v),
            Err(e) => err(&e),
        }
    }

    /// Runs `f` for any named caller, with its name (USER for the user).
    fn anyone(&self, f: impl FnOnce(&Arc<Wallet>, String) -> Result<Value, String>) -> String {
        let name = match self.who() {
            Who::User => USER.to_string(),
            Who::App(n) => n,
            Who::Nobody => return err("not authorized"),
        };
        match self.wallet().and_then(|w| f(&w, name)) {
            Ok(v) => ok(v),
            Err(e) => err(&e),
        }
    }

    /// Starts `f` on its own thread as `owner`'s job.
    /// At most 8 running jobs per caller and 32 in all (PA-7): every job is a thread and a mint
    /// connection.
    /// The user's decision on a grant (with the mint they picked, when approving one of the app's
    /// choices).
    fn decide(&self, grant: String, state: GrantState, pick: Option<String>) -> String {
        self.user(|w| {
            let g = w.decide_grant_at(&grant, state, pick.as_deref())?;
            let mut out = json!({ "grant": g });
            // Approving a grant at a mint the wallet doesn't use yet adds it: through Tor where it
            // can, else directly (a mint on this computer or the local network).
            if g.state == GrantState::Active && w.read(|s| !s.mints.contains_key(&g.mint)) {
                let w = w.clone();
                let mint = g.mint.clone();
                // Only through Tor, never a local address: a mint there is added by hand (CW-1).
                match crate::wallet::auto_route(&mint) {
                    // Busy: the decision stands; the mint is added by the app's next mint request.
                    Ok(route) => match self.job_start(USER, move || w.add_mint(&mint, route)) {
                        Ok(j) => out["job"] = j["job"].clone(),
                        Err(e) => out["mintLater"] = e.into(),
                    },
                    Err(e) => out["mintLater"] = e.into(),
                }
            }
            Ok(out)
        })
    }

    fn job_start(&self, owner: &str, f: impl FnOnce() -> Result<Value, String> + Send + 'static) -> Result<Value, String> {
        let id = random_id();
        let jobs = self.jobs.clone();
        {
            let mut j = jobs.lock().unwrap();
            // Finished jobs are kept an hour for their owner to read.
            let cutoff = now_ms().saturating_sub(3_600_000);
            j.retain(|_, x| x.state == "running" || x.at > cutoff);
            let running = j.values().filter(|x| x.state == "running");
            let (all, mine) = running.fold((0, 0), |(a, m), x| (a + 1, m + (x.owner == owner) as usize));
            if mine >= 8 || all >= 32 {
                return Err("busy: too many wallet requests at once; try again shortly".into());
            }
            j.insert(id.clone(), Job { owner: owner.into(), state: "running", result: Value::Null, error: None, at: now_ms() });
        }
        let jid = id.clone();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| Err("the wallet hit an internal error".into()));
            if let Some(j) = jobs.lock().unwrap().get_mut(&jid) {
                j.at = now_ms();
                match r {
                    Ok(v) => {
                        j.state = "done";
                        j.result = v;
                    }
                    Err(e) => {
                        j.state = "failed";
                        j.error = Some(e);
                    }
                }
            }
            emit_changed("wallet");
        });
        Ok(json!({ "job": id }))
    }
}

impl CashuWalletModule for CashuWalletModuleImpl {
    fn status(&self) -> String {
        match self.who() {
            Who::User => match self.wallet() {
                Ok(w) => ok(w.overview()),
                Err(e) => err(&e),
            },
            Who::App(app) => match self.wallet() {
                Ok(w) => ok(w.app_view(&app)),
                Err(e) => err(&e),
            },
            Who::Nobody => err("not authorized"),
        }
    }

    fn add_mint(&self, url: String, route: String) -> String {
        let route = match route.as_str() {
            "tor" | "" => Route::Tor,
            "direct" => Route::Direct,
            _ => return err("route: tor or direct"),
        };
        self.user(|w| {
            let w = w.clone();
            Ok(self.job_start(USER, move || w.add_mint(&url, route))?)
        })
    }

    fn remove_mint(&self, url: String, force: bool) -> String {
        // A job: it asks the mint whether its invoices were paid, and a call to tor_module from
        // this (the dispatching) thread would wait on itself.
        self.user(|w| {
            let w = w.clone();
            Ok(self.job_start(USER, move || w.remove_mint(&url, force))?)
        })
    }

    fn skip_ahead(&self, url: String) -> String {
        self.user(|w| {
            let w = w.clone();
            Ok(self.job_start(USER, move || w.skip_ahead(&url))?)
        })
    }

    /// The user finishes a payment the mint proved paid but never calls done, without its change.
    fn finish_proven(&self, op: String) -> String {
        self.user(|w| {
            let w = w.clone();
            Ok(self.job_start(USER, move || w.finish_proven(&op))?)
        })
    }

    fn receive(&self, token: String) -> String {
        // All of it in the job: reading the token's keysets may reach the mint, and a call to
        // tor_module from this (the dispatching) thread would wait on itself.
        self.anyone(|w, who| {
            let w = w.clone();
            let me = who.clone();
            Ok(self.job_start(&who, move || {
                let op = w.receive(&token, &me, me == USER, "receive", None, None)?;
                w.run(&op)
            })?)
        })
    }

    fn send(&self, mint: String, unit: String, amount_: i64) -> String {
        self.user(|w| {
            let a = amount(amount_)?;
            let w = w.clone();
            Ok(self.job_start(USER, move || w.send(&mint, &unit, a))?)
        })
    }

    fn request_grant(&self, mint: String, unit: String, limit: i64, period: String, reason: String) -> String {
        self.anyone(|w, who| {
            if who == USER {
                return Err("grants are for apps".into());
            }
            let g = w.request_grant(&who, &mint, &unit, amount(limit)?, &period, &reason)?;
            if g.state == GrantState::Pending {
                emit_changed("grants");
            }
            Ok(json!({ "grant": { "id": g.id, "state": g.state, "limit": g.limit, "period": g.period, "mint": g.mint, "unit": g.unit, "choices": g.choices } }))
        })
    }

    fn decide_grant(&self, grant: String, decision: String) -> String {
        let state = match decision.as_str() {
            "approve" => GrantState::Active,
            "deny" => GrantState::Denied,
            "revoke" => GrantState::Revoked,
            _ => return err("decision: approve, deny or revoke"),
        };
        self.decide(grant, state, None)
    }

    fn approve_grant(&self, grant: String, mint: String) -> String {
        self.decide(grant, GrantState::Active, Some(mint))
    }

    fn spend(&self, grant: String, amount_: i64) -> String {
        self.anyone(|w, who| w.spend(&who, &grant, amount(amount_)?))
    }

    fn settle(&self, token: String, change: String) -> String {
        self.anyone(|w, who| {
            if change.trim().is_empty() {
                w.settle(&who, &token, "")?;
                return Ok(json!({}));
            }
            let w = w.clone();
            let me = who.clone();
            Ok(self.job_start(&who, move || match w.settle(&me, &token, &change)? {
                Some(op) => w.run(&op),
                None => Ok(json!({})),
            })?)
        })
    }

    fn reclaim(&self, token: String) -> String {
        self.anyone(|w, who| {
            let w = w.clone();
            let me = who.clone();
            Ok(self.job_start(&who, move || {
                let op = w.reclaim(&me, &token)?;
                w.run(&op)
            })?)
        })
    }

    fn prepare_mint(&self, mint: String, method: String, unit: String, amount_: i64) -> String {
        self.anyone(|w, who| {
            let a = amount(amount_)?;
            if who == USER && !USER_MINT_METHODS.contains(&method.as_str()) {
                return Err(format!("the wallet tops up only by {}", USER_MINT_METHODS.join(" or ")));
            }
            if who != USER {
                // Apps mint by Lightning, or by an allowance (the private-AI connector): other
                // methods (on-chain, BOLT12) aren't something an app needs (round 6, #1).
                if !APP_MINT_METHODS.contains(&method.as_str()) {
                    return Err(format!("an app mints only by {}", APP_MINT_METHODS.join(" or ")));
                }
                let m = normalize(&mint)?;
                let has = w.read(|s| s.grants.iter().any(|g| g.app == who && g.mint == m && g.state == GrantState::Active));
                if !has {
                    return Err("an app mints only at a mint it has a grant for".into());
                }
            }
            let w = w.clone();
            let me = who.clone();
            Ok(self.job_start(&who, move || {
                // A grant approved a moment ago may still be adding its mint (or couldn't start
                // that job while the wallet was busy): add it here first (PA-7, PA-13).
                let m = normalize(&mint)?;
                if w.read(|s| !s.mints.contains_key(&m)) {
                    w.add_mint(&m, crate::wallet::auto_route(&m)?)?;
                }
                let (op, lock) = w.prepare_mint(&mint, &method, &unit, a, &me)?;
                Ok(json!({ "operation": op, "lock": lock }))
            })?)
        })
    }

    fn start_mint(&self, operation: String, extra: String) -> String {
        self.anyone(|w, who| {
            if w.op_owner(&operation).as_deref() != Some(who.as_str()) && who != USER {
                return Err("no such operation".into());
            }
            let extra: Value = if extra.trim().is_empty() { Value::Null } else { serde_json::from_str(&extra).map_err(|e| format!("extra: {e}"))? };
            // Ignored once the quote exists (a resumed mint).
            let _ = w.set_mint_extra(&operation, &who, extra);
            let w = w.clone();
            Ok(self.job_start(&who, move || w.run(&operation))?)
        })
    }

    fn job(&self, job: String) -> String {
        let who = match self.who() {
            Who::User => USER.to_string(),
            Who::App(n) => n,
            Who::Nobody => return err("not authorized"),
        };
        let j = self.jobs.lock().unwrap().get(&job).cloned();
        match j {
            Some(j) if j.owner == who => match j.state {
                "running" => ok(json!({ "state": "running" })),
                "done" => ok(json!({ "state": "done", "result": j.result })),
                _ => ok(json!({ "state": "failed", "error": j.error })),
            },
            _ => err("no such job"),
        }
    }

    fn keysets(&self, mint: String) -> String {
        // An app learns a mint's keysets only for a mint it has an active grant at: otherwise
        // the answer would tell it which mints the wallet uses (round 2, #5).
        self.anyone(|w, who| {
            if who != USER {
                let m = normalize(&mint)?;
                let has = w.read(|s| s.grants.iter().any(|g| g.app == who && g.mint == m && g.state == GrantState::Active));
                if !has {
                    return Err("keysets are shown for a mint this app has a grant at".into());
                }
            }
            w.keyset_ids(&mint).map(|ids| json!({ "keysets": ids }))
        })
    }

    fn quote_invoice(&self, mint: String, unit: String, invoice: String) -> String {
        self.user(|w| {
            let w = w.clone();
            self.job_start(USER, move || w.quote_invoice(&mint, &unit, &invoice))
        })
    }

    fn pay_invoice(&self, mint: String, unit: String, invoice: String, max: i64) -> String {
        self.user(|w| {
            let max = amount(max)?;
            let w = w.clone();
            self.job_start(USER, move || {
                let (op, _) = w.prepare_melt(&mint, &unit, &invoice, max, None)?;
                w.run(&op)
            })
        })
    }

    fn move_sats(&self, from: String, to: String, unit: String, amount_: i64) -> String {
        self.user(|w| {
            let a = amount(amount_)?;
            let w = w.clone();
            self.job_start(USER, move || {
                let (melt, _, q) = w.prepare_move(&from, &to, &unit, a)?;
                let mut r = w.run(&melt)?;
                r["reserve"] = q["feeReserve"].clone();
                Ok(r)
            })
        })
    }

    fn quote_move(&self, from: String, to: String, unit: String, amount_: i64) -> String {
        self.user(|w| {
            let a = amount(amount_)?;
            let w = w.clone();
            self.job_start(USER, move || w.quote_move(&from, &to, &unit, a))
        })
    }

    fn confirm_move(&self, operation: String, from: String, max: i64) -> String {
        self.user(|w| {
            let max = amount(max)?;
            let w = w.clone();
            self.job_start(USER, move || {
                let melt = w.confirm_move(&operation, &from, max)?;
                w.run(&melt)
            })
        })
    }

    fn backup_phrase(&self) -> String {
        self.user(|w| w.backup_phrase())
    }

    fn phrase_confirmed(&self, confirmed: bool) -> String {
        self.user(|w| w.phrase_confirmed(confirmed).map(|_| json!({})))
    }

    fn restore_from_phrase(&self, words: String, mints: String, force: bool) -> String {
        self.user(|w| {
            let mints: Vec<String> = serde_json::from_str(&mints).map_err(|_| "mints: a JSON array of mint URLs".to_string())?;
            if mints.len() > 32 {
                return Err("at most 32 mints at once".into());
            }
            let w = w.clone();
            self.job_start(USER, move || w.restore_from_phrase(&words, &mints, force))
        })
    }

    fn make_restorable(&self) -> String {
        self.user(|w| {
            let w = w.clone();
            self.job_start(USER, move || w.make_restorable())
        })
    }

    fn retry(&self, operation: String) -> String {
        self.user(|w| {
            let w = w.clone();
            self.job_start(USER, move || w.run(&operation))
        })
    }

    /// Opens the wallet under the module's own directory; resumes interrupted operations a
    /// moment later (the host refuses calls to other modules from inside this hook).
    fn on_context_ready(&self, ctx: &RustModuleContext) {
        let dir = std::path::PathBuf::from(&ctx.instance_persistence_path);
        // Only after the directory is private and the file is really ours (S7).
        let callers = crate::wallet::read_private(&dir.join("callers.json"));
        *self.callers.lock().unwrap() = callers.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let notify: crate::wallet::Notify = Arc::new(|what: &str| emit_changed(what));
        match Wallet::open(dir.join("wallet.json"), Arc::new(TorIpc::default()), Arc::new(Direct::default()), notify) {
            Ok(w) => {
                let w = Arc::new(w);
                let _ = self.wallet.set(w.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(3));
                    w.prune();
                    w.expire_quotes();
                    w.check_held();
                    for op in w.interrupted() {
                        if let Err(e) = w.run(&op) {
                            eprintln!("[cashu_wallet] operation {op} still waits: {e}");
                        }
                    }
                    // A Lightning payment can stay pending for a while: look again every two minutes.
                    loop {
                        std::thread::sleep(Duration::from_secs(120));
                        // Invoices that expired unpaid go (round 4, #7).
                        w.expire_quotes();
                        w.check_held();
                        for op in w.retryable() {
                            match w.run(&op) {
                                Ok(_) => emit_changed("wallet"),
                                Err(e) if e == crate::wallet::ALREADY_DONE => {}
                                Err(e) => {
                                    eprintln!("[cashu_wallet] operation {op} still waits: {e}")
                                }
                            }
                        }
                    }
                });
            }
            Err(e) => eprintln!("[cashu_wallet] {e}"),
        }
    }
}

/// Mint calls through tor_module: a request, then asked after until its answer is in.
#[derive(Default)]
struct TorIpc(OnceLock<tor_module::TorModuleClient>);

/// One call to tor_module, which answers each at once.
const TOR_CALL: Duration = Duration::from_secs(5);
const TOR_POLL: Duration = Duration::from_millis(100);
/// A mint request's budget in Tor: an onion service can take a while to reach.
const TOR_REQUEST_MS: u64 = 120_000;

type Reply = std::sync::mpsc::SyncSender<Result<String, String>>;

fn answer(tx: Reply) -> impl FnOnce(Result<String, logos_rust_sdk::LogosError>) + Send + 'static {
    move |r| {
        let _ = tx.send(r.map_err(|e| e.to_string()));
    }
}

impl TorIpc {
    /// Async, then waited for here: a blocking call waits in a nested event loop on the main
    /// thread, and concurrent ones nest there.
    fn call(&self, send: impl FnOnce(&tor_module::TorModuleClient, Reply)) -> Result<Value, String> {
        let client = self.0.get_or_init(tor_module::TorModuleClient::new);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        send(client, tx);
        let reply = rx.recv_timeout(TOR_CALL + Duration::from_millis(500)).map_err(|_| "tor_module did not answer (is Tor installed?)".to_string())??;
        serde_json::from_str(&reply).map_err(|e| format!("tor_module: {e}"))
    }
}

impl Http for TorIpc {
    fn send(&self, method: &str, url: &str, body: Option<&[u8]>, isolation: &str) -> Result<(u16, Vec<u8>), String> {
        let spec = json!({
            "method": method, "url": url, "http2": false, "isolation": isolation, "timeoutMs": TOR_REQUEST_MS,
            "headers": [["content-type", "application/json"], ["accept", "application/json"]],
        })
        .to_string();
        let body = body.unwrap_or_default().to_vec();
        let refused = |v: &Value| format!("Tor: {}", v["error"].as_str().unwrap_or("refused"));
        let id = match self.call(|c, tx| c.request_async_with_timeout(&spec, &body, TOR_CALL, answer(tx)))? {
            v if v["ok"] == true => v["request"].as_str().unwrap_or_default().to_string(),
            v => return Err(refused(&v)),
        };
        let deadline = std::time::Instant::now() + Duration::from_millis(TOR_REQUEST_MS + 10_000);
        loop {
            if std::time::Instant::now() > deadline {
                return Err("Tor: no answer in time".into());
            }
            std::thread::sleep(TOR_POLL);
            match self.call(|c, tx| c.response_async_with_timeout(&id, TOR_CALL, answer(tx)))? {
                v if v["ok"] == true && v["state"] == "pending" => continue,
                v if v["ok"] == true && v["state"] == "done" => {
                    let status = v["status"].as_u64().unwrap_or(0) as u16;
                    let b64 = v["body"].as_str().unwrap_or("");
                    if b64.len() > (crate::http::MAX_RESPONSE / 3 + 1) * 4 {
                        return Err("Tor: the mint's answer is too large".into());
                    }
                    let body = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| format!("Tor: {e}"))?;
                    return Ok((status, body));
                }
                v if v["ok"] == true => return Err(format!("Tor: {}", v["error"].as_str().unwrap_or("failed"))),
                v => return Err(refused(&v)),
            }
        }
    }
}

impl AboutToUnload for CashuWalletModuleImpl {
    /// Every operation is on disk before it reaches a mint; an unload in the middle is resumed
    /// at the next start.
    fn about_to_unload(&self) -> Shutdown {
        Shutdown::Synchronous
    }
}

#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    logos_install!(CashuWalletModuleImpl);
}
