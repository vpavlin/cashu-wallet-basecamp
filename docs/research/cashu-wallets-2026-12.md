# Cashu wallet invariants: source-backed research

Date: 2026-12-15. Prepared for a Rust wallet built on cdk 0.18.x (NUT-13 seed + NUT-09 restore).

## Sources and versions

| Source | Revision read | Notes |
|---|---|---|
| cashubtc/nuts | `be719fb` (2026-12-09) | The repo is now split: the top-level NUTs cover **v3 keysets** and `legacy/` covers **pre-v3 keysets** (ids `00…`/`01…`). cdk 0.18.x speaks the legacy (v1/v2 keyset) protocol, so **`legacy/*.md` is the binding text for us**. NUT-11/12/14 exist only under `legacy/` (DLEQ moved into v3 NUT-00). |
| cashubtc/cdk | tag **v0.18.8** (`4defb49`), cross-checked against `main` `b9d4339` (2026-12-15) | Wallet code: `crates/cdk/src/wallet/`. File:line refs below are v0.18.8 unless marked `main`. |
| cashubtc/nutshell | `main` `ae2f54b` (2026-12-14) | `cashu/wallet/` |
| cashubtc/cashu-ts | `main` `be82cc1` (2026-12-15) | `src/` |

Spec links: `https://github.com/cashubtc/nuts/blob/be719fb/legacy/NN.md`. CDK links: `https://github.com/cashubtc/cdk/blob/v0.18.8/<path>#L<n>`.

Tag legend used in the invariant list: **[SPEC-MUST]**, **[SPEC-SHOULD]**, **[SPEC-implied]** (consequence of spec mechanics, not stated), **[CDK]**, **[NUTSHELL]**, **[TS]**, **[AUDIT/INCIDENT]**, **[OURS]** (no source; our own derivation — flagged so it isn't mistaken for prior art).

---

## 1. What the NUTs actually constrain on the wallet side

### 1.1 Secrets and counters (legacy NUT-13)

- "the wallet **MUST** keep track of a separate counter for each keyset `k` it uses. The wallet **MUST** keep track of multiple keysets for every mint it interacts with." (legacy/13.md:19)
- Counter semantics are **informal**: "The wallet starts with `counter_k := 0` upon encountering a new keyset and increments it by `1` every time it has successfully minted new ecash with this keyset. The wallet stores the latest `counter_k` in its database" (legacy/13.md:253). "Successfully minted" is ambiguous about failed/timed-out requests; nothing says "reserve before send".
- On keyset version change: "wallets **MUST** use the appropriate derivation method based on the keyset ID version and **retain the existing `counter_k` value** for each keyset" (legacy/13.md:255).
- Derivation: v1 (`00`) BIP32 path `m/129372'/0'/{keyset_int}'/{counter}'/{0|1}`; v2 (`01`) HMAC-SHA256 over `"Cashu_KDF_HMAC_SHA256" || keyset_id || u64_be(counter) || type` (legacy/13.md:28-43, 222-250). The **keyset id is part of the derivation**, so the same counter value on two different keysets gives different secrets.
- P2PK keys: separate BIP32 path `m/129373'/10'/0'/0'/{counter}` (legacy/13.md:44-54).
- NUT-20 quote-lock key: "The wallet **SHOULD** use a new counter value for each mint quote request. The NUT-20 quote locking counter is independent from NUT-13 keyset counters" (legacy/20.md:60); "wallets **SHOULD** generate a unique public key for each mint quote request" (legacy/20.md:42).
- **The spec never says "a wallet MUST NOT reuse a (keyset, counter) pair".** Reuse is prevented only indirectly: mints store every `B_` they sign (legacy/09.md: "Mints must store the BlindedMessage and the corresponding BlindSignature … every time they issue a BlindSignature") and reject re-signing with error **11003 "Outputs already signed"** (error_codes.md). So counter reuse surfaces as a *mint error*, not as silent double-signing — unless the earlier request with that counter never reached the mint, in which case reuse is harmless.

### 1.2 Restore (legacy NUT-09 + NUT-13)

- NUT-09 is **optional**. Its stated purposes are both "backup recovery of a lost wallet" **and** "recovering the response of an interrupted swap request" (legacy/09.md:13).
- Restore response: "`outputs` and `signatures` are of the same length and for every entry `outputs[i]`, there is a corresponding entry `signatures[i]`" (legacy/09.md). The mint returns only outputs it has signed, i.e. a **subset**, in its own order.
- Restore algorithm (legacy/13.md:324-334, "recommended", no MUST): start `counter = 0`; batches of **100**; "Repeat restore until **three consecutive batches are returned empty**"; "**Reset `counter` to the value at the last successful restore + 1**". Rationale stated: "to be confident that the restore process did not miss any `Proofs` that might have been generated with larger gaps in the `counter`". So the **effective gap tolerance is 200-299 unused counters** (depends where in a batch the last hit was).
- After restore the wallet "additionally needs to check for the `Proofs` spent state using NUT-07. The wallet deletes all `Proofs` which are already spent" (legacy/13.md:320-322).
- Restore is per keyset: since counters are per keyset (1.1), every keyset of every mint must be scanned (spec is silent on whether inactive keysets must be scanned — CDK learned that they must, see 2.4).
- The v3 NUT-13 (13.md:257-268) keeps the identical 100/3/last+1 rule.

### 1.3 Swap / mint / melt request rules

- Swap outputs **SHOULD** be ordered by amount ascending for privacy (legacy/03.md:19); all inputs/outputs same unit **MUST** (legacy/03.md:42).
- Fees: "wallets **MUST** add fees to the inputs or, vice versa, subtract from the outputs"; mint checks `sum(inputs) - fees == sum(outputs)`, `fees = ceil(Σ input_fee_ppk / 1000)` per-input by keyset (legacy/02.md:39-63).
- Outputs "**MUST** be from keysets that are `active` when the mint accepts the request"; "When constructing outputs for a transaction, wallets **MUST** choose only `active` keysets" (legacy/02.md:25,35). "Acceptance binds the outputs to their keyset. The mint **MUST** sign them using that keyset, even if it is deactivated before signing is complete" (legacy/02.md:29).
- Mint: "The total output amount **MUST NOT** exceed the quote's currently mintable amount, `amount_paid - amount_issued`" (legacy/04.md:122).
- NUT-20: if a quote carries a pubkey the mint **MUST** reject an unsigned mint request (legacy/20.md:205). BOLT12 and onchain quotes **require** a pubkey (legacy/25.md:26, legacy/30.md:24,102).

### 1.4 DLEQ (legacy NUT-12)

- "If a DLEQ proof is included in the mint's `BlindSignature` response, wallets **MUST** verify the DLEQ proof." (legacy/12.md:130)
- "If a DLEQ proof is included in a received token, wallets **MUST** verify the proof." (legacy/12.md:152)
- "The entire `dleq` field **SHOULD** be removed before sending a `Proof` to the mint as an input" (privacy, legacy/12.md:109).
- NUT-12 is optional for mints: a *missing* DLEQ is not a spec violation. (In v3 DLEQ is folded into mandatory NUT-00.)
- Keyset id: "Wallets **SHOULD** compute the keyset `id` for a given keyset themselves to verify that the mint is using the correct keyset" (legacy/02.md:19).

### 1.5 Quote states and expiry

Mint quotes (legacy/04.md, 23.md, 25.md, 30.md):
- Accounting is `amount_paid` / `amount_issued` / `updated_at`; **mintable = `amount_paid - amount_issued`** (legacy/04.md:83-85). `state` (UNPAID/PAID/ISSUED) is deprecated: "Wallets **SHOULD** use `amount_paid` and `amount_issued` instead of `state`" (legacy/23.md:44-50).
- "`expiry` is a deadline for **payment, not for issuance**. Mints **MUST NOT** refuse to issue a quote's currently mintable amount solely because `expiry` has passed. Mints **MAY** credit payments received after `expiry`" (legacy/04.md:87). **=> a wallet must never stop trying to mint a paid quote because it "expired".**
- "Wallets that receive multiple responses for the same quote **MUST NOT** replace locally stored quote data with a response whose `updated_at` is lower than the latest" (legacy/04.md:89). (Monotone quote state.)
- `expiry` is `<int|null>` ("`null` if it does not expire", legacy/04.md:77). BOLT12 offers and onchain addresses "can be paid multiple times, allowing the wallet to mint multiple times for one quote" (legacy/25.md:132, legacy/30.md:147) => such quotes **have no terminal state** from the wallet's point of view.
- Onchain: "If `expiry` is not `null`, the wallet **SHOULD NOT** send payments to the request after `expiry`"; mint keeps tracking txs detected before expiry until confirmed; payments first seen after expiry **MUST NOT** increase `amount_paid` (legacy/30.md:52). UTXOs below `min_amount` **MUST NOT** count and are not aggregated (legacy/30.md:90) — i.e. funds can be *permanently* lost by a sub-minimum payment; wallets **SHOULD NOT** send below `min_amount` (legacy/30.md:155).
- Quote id is a bearer secret: "**MUST** remain a secret between user and mint … A third party who knows the `quote` ID can front-run and steal the tokens" (legacy/04.md:93) — NUT-20 signing closes this.

Melt quotes (legacy/05.md, 08.md, 23.md, 30.md):
- States `UNPAID` / `PENDING` / `PAID` (legacy/05.md:84-88); cdk also models `FAILED`/`UNKNOWN`.
- Async: "If the method-specific NUT requires asynchronous execution, the mint **MUST** process melt requests … asynchronously"; response is `PENDING` and the wallet "must then monitor" (legacy/05.md:34,130-139). Onchain melts are **always async**; "The wallet **MUST** monitor the quote state through the check quote endpoint until the transaction reaches the required number of confirmations" (legacy/30.md:228). `fee_index` is fixed once selected (legacy/30.md:241).
- NUT-07 use case: after a slow melt the wallet checks its *pending* proofs: `PENDING` = still in flight, `SPENT` = succeeded, `UNSPENT` = failed (legacy/07.md:32). Mints **MUST** track PENDING proofs (legacy/07.md:23).
- NUT-08 blank outputs: count = `max(ceil(log2(fee_reserve)), 1)` (0 if `fee_reserve == 0`); `Alice` **MUST** set blank amount to 0; mint **MUST** fill leading blanks, return all non-zero signatures **in order**, **MUST** sign with the blanks' keyset even if since deactivated; wallet **MUST** unblind with the keyset named by each signature's id and **MUST NOT** reject change because that keyset is no longer active (legacy/08.md:15-45,121,141).

### 1.6 Keysets (legacy NUT-02)

- Wallets "must respect the `active` and the `input_fee_ppk` properties" (legacy/02.md:13). Inactive-keyset proofs remain valid inputs (02.md:25).
- "Wallets **SHOULD** prioritize swaps with `Proofs` from inactive keysets … **CAN** swap their entire balance from an inactive keyset to an active one as soon as they detect that the keyset was deactivated" (02.md:35).
- `final_expiry`: after it "the Mint is no longer obliged to fulfill promises signed with the keys from that keyset … can irrevocably remove all of the nullifiers" (02.md:126-128) => proofs on a keyset past `final_expiry` may become worthless; a wallet must rotate out before then.
- Startup refresh: wallets fetch keyset list on startup; "If any of the keysets has changed its `active` flag, update it in the db" (02.md:233-240).

### 1.7 Retry/idempotency (NUT-19, optional)

- NUT-19 caches successful responses for `cached_endpoints` for `ttl` seconds (null = forever) so "wallets [can] replay requests on cached endpoints and … recover the desired state after a network interruption" (19.md:7). Only successful (200) responses are cached. **Optional** — a mint that supports neither NUT-19 nor NUT-09 gives the wallet **no protocol path** to recover a lost swap/mint response.

### 1.8 Phrase / seed

- Seed = BIP39 seed from a 12-word mnemonic "which the user stores in a secure place" (13.md:15). NUT-27 derives a Nostr mint-list backup key from the **same** seed with a domain separator (27.md:15-40) — i.e. the phrase also unlocks the user's mint list on public relays. Nothing in the NUTs addresses phrase handling, export, or third-party access.

### 1.9 Multi-device

- NUT-27 intro: restore "mint configuration across different devices or wallet instances using their mnemonic seed phrase" (27.md:7) — this is *mint-list* sync, not proof/counter sync.
- **No NUT describes concurrent use of one seed on two devices.** There is no counter-sync mechanism in the protocol. (See section 4 for wallet-side evidence.)

---

## 2. CDK 0.18.8 wallet: concrete design choices

### 2.1 Counter: reserve-ahead, monotone, never rolled back

- DB primitive: `increment_keyset_counter(keyset_id, count) -> new_value`, "Atomically increment Keyset counter and return new value" (`crates/cdk-common/src/database/wallet/mod.rs:115-116`). SQL is a single `INSERT … ON CONFLICT DO UPDATE SET counter = counter + :count RETURNING counter` (`crates/cdk-sql-common/src/wallet/mod.rs:995-1023`). No "set", only "add".
- Every output-producing operation **increments by the number of outputs before building the request**, then derives secrets from `[new - n, new)`: mint `issue/saga/mod.rs:418-441`, swap `swap/mod.rs:223`, melt change `melt/saga/mod.rs:836-852`, receive `receive/saga/mod.rs:462`.
- **Counters are never decremented.** `issue/saga/compensation.rs:6-10`: "Counter increments are not reversed because: 1. They don't cause data loss (just potentially unused counter values) 2. The secrets can be recovered via the restore process 3. Reversing could cause issues if concurrent operations used adjacent counters". Same rule in issue resume (`issue/saga/resume.rs`, "Counter increments are not reversed (by design)").
- The saga records `counter_start`/`counter_end` + the exact `BlindedMessage`s sent, so recovery can re-derive secrets and call `/restore` on exactly that range (`issue/saga/mod.rs:470-491`, `swap/saga/mod.rs:146-166`). Note: `counter_end` is re-read with a second `increment(…, 0)` call after the reserving increment (`issue/saga/mod.rs:473-478`), so under concurrent increments the *recorded* range can be shifted (recovery still has the stored blinded messages and matches by `B_`, so this is mostly benign, but it is a non-atomic read).
- Historical bugs (CDK CHANGELOG.md): v0.6.0 "Keyset counter was **overwritten** when keyset was fetched from mint"; v0.12.0 migrations "increment keyset counters by 1 for existing keysets with counter > 0" (an off-by-one between "last used" and "next unused" semantics = counter reuse); v0.17.0 "Keyset counter overflow is rejected". These are exactly our "counter reuse" class.
- **Restore sets the counter additively**: after scanning a keyset, `increment_keyset_counter(&keyset.id, highest + 1)` (`mod.rs:944-953`; same on `main` `mod.rs:957-959`). On a fresh DB (counter 0) that yields the spec's "last + 1". On a DB whose counter is already `c > 0` it yields `c + highest + 1` — an *overshoot*. Overshoot is safe against reuse but **widens the gap**: if `c + highest + 1 - highest > ~200` unused counters precede the next real output, a later restore that stops after 3 empty batches would miss everything after it. (Our observation from the code; not reported upstream as far as we found. Compare the NUT-20 derivation counter, which correctly uses max-catch-up: `issue/mod.rs:893-904`, `mod.rs:1180-1205`.)

### 2.2 Errors and timeouts: definitive vs ambiguous

- `Error::is_definitive_failure()` (`crates/cdk-common/src/error.rs:703-790`) splits errors into "safe to revert" (validation errors, HTTP **4xx**, unknown keyset, inactive keyset, expired quote, unbalanced tx, …) and "ambiguous / unsafe to revert" (**Timeout, 5xx, Internal, ConcurrentUpdate, 11003 BlindedMessageAlreadySigned, TokenAlreadySpent, UnknownPaymentState, PendingQuote**). Tests pin the classification (`error.rs:605-640`).
- On a definitive failure the saga runs its compensations (release reserved proofs, release quote, delete saga); on an ambiguous failure it **returns the error and leaves the saga + reservations in place** for `recover_incomplete_sagas()` (`swap/saga/mod.rs:230-243`, `issue/saga/mod.rs:1133-1145`, `receive/saga/mod.rs:417-429`, `send/saga/mod.rs:979-988`). Test: swap that gets 11003 leaves inputs `Reserved` with `used_by_operation` set (`swap/mod.rs:440-476`).
- CDK does **not** auto-bump-and-retry on 11003. Because the counter was already advanced before the request, the *next* operation naturally uses fresh counters.
- Melt is special: on any error from `post_melt` the saga immediately checks the melt quote state; `Unpaid/Failed/Unknown` -> release, **unless** the mint reports a `payment_proof` (preimage/outpoint), in which case it stays pending "to avoid loss"; `Paid` -> finalize with change (`melt/saga/mod.rs:1019-1105`).
- HTTP retries: the client only auto-replays a POST if the mint advertises NUT-19 caching for that path, within the advertised TTL, and the transport error is "replay-safe" (`mint_connector/http_client.rs:291-370`). Without NUT-19, no automatic retry.

### 2.3 Sagas = write-ahead intent log + startup recovery

- Each op is a typestate saga persisted in a `saga` table with an optimistic-lock `version` (`crates/cdk-common/src/wallet/saga/mod.rs:1-27`, `cdk-sql-common/src/wallet/mod.rs:~1549`). State diagrams: swap `ProofsReserved -> SwapRequested` (`swap/saga/mod.rs:6-32`); melt `ProofsReserved -> MeltRequested -> PaymentPending` (`melt/saga/mod.rs:6-32`); issue `SecretsPrepared -> MintRequested`.
- The saga state is updated to `*Requested` **before** the network call (`swap/saga/mod.rs:216-224`; melt "Update saga state to MeltRequested BEFORE making the melt call", `melt/saga/mod.rs:868`).
- `Wallet::recover_incomplete_sagas()` (`recovery.rs:349-445`) is "Required" on startup per the wallet README (`crates/cdk/src/wallet/README.md:26-28`); it is **caller-invoked**, needs network, and is per (mint, unit). Outcomes: Recovered / Compensated / **Skipped** (mint unreachable or payment pending; retried next call) / Failed.
- Resume rules:
  - Before the request (`ProofsReserved`, `SecretsPrepared`): compensate (release).
  - Swap after the request (`swap/saga/resume.rs:65-150`): (1) are the expected output `Y`s already in the DB? -> done; (2) **replay** the identical request (NUT-19 cache); (3) NUT-07 check inputs: all `SPENT` -> `/restore` the stored outputs; `UNSPENT` -> compensate; check fails -> Skipped. If `/restore` yields nothing, inputs are marked spent, saga deleted and the user is told "Run wallet.restore()" (`swap/saga/resume.rs:219-245`).
  - Issue after the request: replay, then `/restore` (`issue/saga/resume.rs:1-11, 83-130`).
  - Melt after the request: check melt quote: Paid -> finalize + restore change; Unpaid/Failed -> compensate **unless a payment proof exists**; Pending/Unknown/unreachable -> Skipped (`melt/saga/resume.rs:91-200`).
- `/restore` errors: 4xx (e.g. 404 on a mint without NUT-09) are "definitive" -> `Unavailable`; 5xx/timeouts -> error, retry later (`recovery.rs:469-490`). For fixed-output ops the restore response must cover **every** expected output exactly once or it is rejected (`recovery.rs:493-512`, `OutputRecoveryMode::Complete`); melt change uses `Partial`.
- History: `recover_incomplete_sagas()` added in v0.15.0 "to recover from interrupted operations and prevent proofs from being stuck in reserved states" (CHANGELOG.md:410).

### 2.4 Restore (NUT-09/13)

- `restore()` = NUT-13 defaults **batch 100, gap 3** (`mod.rs:676-684`; `NUT13Options` in `cdk-common/src/wallet/mod.rs:~400-430`), overridable via `restore_with_opts`.
- Scans **all keysets of the wallet's unit, active and inactive** (`mod.rs:713-717`). History: v0.16.0 "Wallet restore now scans all keysets, including inactive ones, to prevent missed funds (#1753)"; v0.14.3 "Fix wallet restore gaps" (CHANGELOG.md:367,457).
- Matches returned signatures to requested outputs **by `B_`**, not by position; rejects length mismatches; validates amounts/keyset/DLEQ (`mod.rs:742-818`).
- Checks NUT-07 state of every restored proof; stores only `UNSPENT`/`PENDING` ones **not already known** ("Proofs the wallet already stores are left as they are, so restoring into a wallet in use does not release proofs held by a pending send", `mod.rs:690-697, 846-923`).
- Counter afterwards: additive `highest + 1` (see 2.1).

### 2.5 Keysets

- `keysets()` tries a fresh fetch, falls back to cache/DB on failure, hard-fails only when nothing is cached (`keysets.rs:11-60`). Metadata cache TTL default **3600 s** (`mint_metadata_cache.rs:230`).
- Keyset id is **verified against the keys** (`verify_keyset_info`, `mint_metadata_cache.rs:103-115`, error `IncorrectKeysetId`).
- Outputs use the **active keyset with the lowest `input_fee_ppk`** (`keysets.rs:72-96`).
- Rotation race: `retry_on_inactive_keyset` — if the mint answers `InactiveKeyset` (12002), refresh keysets and retry **once**, only if a *different* active keyset appeared (`keysets.rs:98-150`). 12002 is a definitive failure, so the first attempt's reservations are released and its counters burned.
- Token decoding loads inactive keysets too (`keysets.rs:173-198`).
- `add_mint_keysets` replaces unit/active/fee/final_expiry for known keysets (`cdk-common/.../wallet/mod.rs:126-136`) and (post v0.6.0 fix) must not touch the counter.

### 2.6 Proof states, reservation, ownership

- Wallet-local states: `Unspent, Pending, Reserved, PendingSpent, Spent` (`crates/cashu/src/nuts/nut07.rs:25-40`). Balance counts only `Unspent` (`balance.rs:17`).
- Each proof has `used_by_operation` (owning saga id) and `created_by_operation`. Reservation is a **compare-and-set**: `UPDATE proof SET state='RESERVED', used_by_operation=:op WHERE y IN (:ys) AND state='UNSPENT'`, error `ProofNotUnspent` if the row count differs (`cdk-sql-common/src/wallet/mod.rs:1618-1655`).
- Compensation releases only proofs owned by that saga and only if the saga still exists ("Never mutate proofs from a stale in-memory action", `saga/mod.rs:84-140`).
- `check_all_pending_proofs()` only touches pending/reserved proofs **not owned by a saga** (`proofs.rs:138-175`).
- Spent inputs are marked `Spent`, not deleted (`swap/saga/mod.rs:381-390`).

### 2.7 Melt with blank outputs

- Blank count `max(ceil(log2(change_amount)), 1)` where `change_amount = inputs - quote.amount - input_fee` (i.e. it covers fee_reserve **and** input overselection), derived **deterministically from the counter** (`PreMintSecrets::from_seed_blank`, `melt/saga/mod.rs:830-852`). Counter range stored in the saga so change is recoverable via `/restore` in `Partial` mode.

### 2.8 Persistence and idempotency

- Proofs are keyed by `Y` (`y BLOB PRIMARY KEY`, sqlite migrations), so inserting the same proof twice cannot create two balance entries. **But** `update_proofs` is an upsert that overwrites `state` (`cdk-sql-common/src/wallet/mod.rs:760-800`): re-inserting a known proof can regress `Spent -> Unspent`; restore explicitly filters known `Y`s for this reason (`mod.rs:846-870`).
- `update_proofs(added, removed)` is one DB transaction; but the swap finalize does `update_proofs(added)` and `update_proofs_state(inputs, Spent)` as **two** calls (`swap/saga/mod.rs:381-390`); the saga + "outputs already in DB" fast path (`swap/saga/resume.rs:158-205`) is what repairs a crash in between.
- Transactions (history) are keyed by `TransactionId::from_saga_id` and written with `INSERT … ON CONFLICT(id) DO UPDATE` (`cdk-common/src/wallet/mod.rs:786-815`, `cdk-sql-common/src/wallet/mod.rs:915-919`) => recording the same op twice is idempotent.
- Mint quotes: monotone accounting — responses with lower `updated_at`, `amount_paid` or `amount_issued` are ignored; `amount_issued > amount_paid` is rejected (`issue/mod.rs:144-180`; CHANGELOG v0.18.0 #2119). A quote is reserved by an operation (`used_by_operation`) and orphaned reservations are cleaned on recovery (`recovery.rs:672`).
- Quote expiry: CDK only **warns** when minting an expired quote ("Attempting to mint with expired quote.", `issue/saga/mod.rs:395-398`) — consistent with NUT-04's "expiry is for payment, not issuance". `expiry: None` is stored as 0 = never (`issue/mod.rs:326-335`).
- Unissued-quote polling set: v0.18.8 `get_unissued_mint_quotes` = `amount_issued = 0 OR payment_method = 'bolt12'` (`cdk-sql-common/src/wallet/mod.rs:426-434`) — **an onchain quote that has been partly issued drops out of the polling set** even though it can be paid again. `main` changed it to `amount_issued = 0 OR amount_paid > amount_issued OR payment_method <> 'bolt11'` (`main: cdk-sql-common/src/wallet/mod.rs:441-447`). There is **no expiry-based pruning**: unpaid bolt11 quotes stay in the set indefinitely; reusable bolt12/onchain quotes stay forever.
- NUT-20 quote keys: deterministic from the seed with their own persistent counter (CHANGELOG v0.18.0 #2321); a lost DB can recover a paid-but-unminted quote **only if the quote id is known** (`crates/cdk/examples/restore-mint-quote.rs:1-12`; v3 13.md:57: "derive candidates … and match them against the quote's `pubkey`"). There is no NUT endpoint to enumerate a wallet's quotes.

### 2.9 DLEQ

- `validate_mint_response_signatures` (`blind_signature.rs:14-72`) checks, for every returned signature: count == requested count, amount == requested (or blank 0), **keyset id == requested keyset id**, and DLEQ **if present** ("DLEQ proofs are optional for compatibility, but when present they are verified"). A missing DLEQ is accepted. Received tokens: DLEQ verified if present (`receive/saga/mod.rs:148-155`).

### 2.10 Multiple instances

- CDK's concurrency story is **multiple processes sharing one database** ("mobile app backgrounded while desktop app runs"), solved by optimistic locking on sagas and CAS reservations (`cdk-common/src/wallet/saga/mod.rs:1-27`). It is **not** a story for two databases on one seed.
- CDK tests treat "multi-device usage" only as a source of **counter gaps** that restore must tolerate (`cdk-integration-tests/tests/happy_path_mint_wallet.rs:509-560`, `test_restore_with_counter_gap`).

---

## 3. nutshell and cashu-ts (brief)

Survey done over the two repos' `main` (paths relative to repo root). The high-stakes nutshell lines were re-read by hand (`wallet.py:670-700`, `:1425-1470`); the rest is a sub-agent's code reading with line refs and was not executed.

### 3.1 nutshell (`cashu/wallet/`)

| Topic | Behaviour | Ref |
|---|---|---|
| Counter storage | `keysets.counter` per keyset; `bump_secret_derivation` = read + `counter = counter + :by`, returns old value; `set_secret_derivation` hard-sets | `crud.py:598-641` |
| Counter reservation | `generate_n_secrets` bumps under a DB table lock (SQLite: exclusive lock); lock covers only read+bump, not the request | `secrets.py:185-223`, `core/db.py:372-379` |
| Swap / melt / construct_outputs | bump **before** request, never rolled back | `wallet.py:792, 922-924, 1153` |
| **Mint path (unsafe)** | "quirk: we skip bumping the secret counter in the database since we are not sure if the minting will succeed" — peeks with `skip_bump=True`, bumps **after** success. Lost response => counter not advanced => next op re-derives same secrets => 11003; quote is ISSUED, ecash recoverable only by NUT-09 restore. Two concurrent ops can also read the same start. | `wallet.py:673-696` |
| Local reuse guard | `_check_used_secrets` checks only the `proofs` table, not `proofs_used` | `wallet.py:490-497`, `crud.py:229-241` |
| Error handling | every mint error becomes a generic `Exception` with code in text; no branching on 11001/11002/11003; 60 s timeout, melt `timeout=None`; no retries | `wallet/v1_api.py:84,119-141,540` |
| Swap failure | inputs **not reserved** during swap; failed/timed-out swap leaves inputs "spendable"; manual `cashu burn --force` -> `invalidate(check_spendable=True)` | `wallet.py:740-839`, `cli/cli.py:1114-1144` |
| Melt failure | inputs reserved with `melt_id`; **any exception un-reserves them** (even if mint has them PENDING); PENDING keeps reserved; PAID invalidates and builds change; pending-then-paid change is not recovered | `wallet.py:904-988`, `:859-902` |
| Restore | defaults **batch 25, `to=2`**; `empty_batches` **never reset** (stops after 2 empty batches total, not consecutive); starts from the current counter, not 0 (CLI only allows restore into empty wallet); counter reset arithmetic (`i - last_restore_count`) can leave the counter **below** already-used indices | `wallet.py:1417-1581` (esp. `:1425-1470`), `cli.py:1692-1712` |
| Keysets | refresh on every load; soft-delete keysets the mint dropped unless they hold proofs; `active` only updated active->inactive; fee change to 0 ignored (truthiness); **keyset-id check is dead code** (`id` compared with itself) | `wallet.py:299-392`, `core/base.py:903-915` |
| Proof state | flags `reserved`, `send_id`, `melt_id`; no PENDING state; spent proofs moved to `proofs_used` | `transactions.py:261-287`, `crud.py:159-189` |
| Blanks | `max(ceil(log2(fee_reserve)),1)`, deterministic, counter bumped | `core/helpers.py:61-70` |
| Quotes | staleness-checked merge; CLI polls until expiry or 5 min; no startup reconciliation | `wallet.py:589-636`, `cli.py:757-766` |
| DLEQ | verified on receive and own outputs; **bug**: `return` instead of `continue` on first proof lacking DLEQ skips the rest; presence never required | `wallet.py:1013-1015, 723-724, 1091-1092` |
| Crash safety | every step its own write; outputs never stored before sending; crash between "store new" and "invalidate inputs" leaves both | `wallet.py:1155-1163, 1214-1219` |
| Multi-device | no docs or warnings | — |

### 3.2 cashu-ts (`src/`) — a stateless library

| Topic | Behaviour | Ref |
|---|---|---|
| Counter contract | `CounterSource { reserve(key,n), reserveAt(key,start,count), advanceToAtLeast(key,min), snapshot?, setNext? }`. Doc: "an implementation that ever replays a value silently mints duplicate proofs … **Reserve and persist atomically, and never roll a cursor back.** Quote locks … have no equivalent detector at all, … so their cursor must advance on every quote request." | `src/wallet/CounterSource.ts:30-78` |
| Default source | in-memory `EphemeralCounterSource`, per-key lock chain; persistence via `wallet.on.countersReserved` event which is **not awaited** — the docs admit a crash between reserve and save can reuse counters | `CounterSource.ts:121-203`, `docs-src/deterministic_counters.md:34-37,124` |
| Timing | counters reserved in `prepare*` before any network call; failures burn counters, no rollback; `reserveAt` throws if range already issued | `Wallet.ts:991-1060, 1022-1040` |
| Errors | typed `MintErrorCode`, helpers `isAlreadyIssuedError` (11003/20002), `isPendingError`, `isProofsAlreadySpentError`; **no auto bump-and-retry on 11003**; keyset refresh on 12xxx throws `StaleKeysetError` | `src/model/Errors.ts:279-318`, `Wallet.ts:941-959` |
| Transport | 5 min per attempt; NUT-19-cached endpoints retried with backoff (≤3, within TTL); other POSTs never retried | `transport/request.ts:516-519, 584-669` |
| Recovery model | "persist the preview": `prepareSwap*/prepareMint/prepareMelt` return a serialisable preview the app must store **before** sending; replay under NUT-19 or `restoreSwapPreview` via `/restore`; `MeltChangeError` carries `outputData` for later change | `Wallet.ts:1541-1543, 2057-2058, 2958, 5012-5014`; `docs-src/usage/restore_proofs.md:65-73` |
| Proof state | none: "Wallet classes are mostly stateless … Your app must therefore manage state" | `README.md:27` |
| Restore | gap = **300 consecutive unused counters** (not batches); batch 500 (HMAC) / 200 (BIP32); NUT-07 checked first, spent dropped, pending kept; `lastCounterWithSignature` counts spent ones; **does not advance counters** — caller must `advanceToAtLeast(id, last+1)`; `restoreAll` scans inactive keysets | `Wallet.ts:2738-2880, 3000-3075`, `_internal.ts:225-229`, `restore_proofs.md:15-22` |
| Keysets | `verifyKeysetId` re-derives id from keys+unit+fee+expiry; unverifiable keys discarded; verified keys kept after rotation; outputs only on active keysets; default keyset = highest version, lowest fee, latest expiry | `Keyset.ts:129-190`, `KeyChain.ts:211-320`, `Wallet.ts:740-749` |
| Blanks | bigint `max(ceilLog2(feeReserve),1)`, deterministic; inactive keyset => melt fails unless `nut08Change:false`; change rebuildable later via `createMeltChangeProofs` | `Wallet.ts:4836-4868, 5034-5090` |
| Quotes | NUT-17 websockets + polling fallback; no local expiry check | `WalletEvents.ts:338-760` |
| DLEQ | if present must verify (own outputs and received); `requireDleq` / `requireSigDleq` make absence fatal; `toProof` rejects mismatched keyset id/amount | `Wallet.ts:1612-1619, 3555-3585`, `src/model/OutputData.ts:199-262` |
| Multi-instance | "multiple wallet instances … can reserve **overlapping counter ranges**, causing 'outputs have already been signed' errors" — fix: one shared source; `withKeyset`: "Do NOT pass a fresh CounterSource for the same seed"; cross-device: only "call `advanceToAtLeast` after a restore or cross device sync" | `deterministic_counters.md:79-111`, `Wallet.ts:1122-1123` |

### 3.3 Cross-wallet comparison of the things that bit us

| | CDK 0.18.8 | nutshell | cashu-ts |
|---|---|---|---|
| Counter reserved before request | yes (all ops) | yes except **mint** (after) | yes (`prepare*`) |
| Counter rollback on failure | never | never (but mint never bumped) | never |
| Auto bump+retry on 11003 | no (ambiguous, saga kept) | no | no |
| Restore batch / stop rule | 100 / 3 consecutive empty batches | 25 / 2 empty batches **total** | 300 consecutive empty counters |
| Counter after restore | `+= highest+1` (additive) | arithmetic revert (can undercount) | caller's job |
| Inactive keysets restored | yes (since 0.16) | yes | yes |
| Ambiguous-failure handling | saga kept, replay -> NUT-07 -> /restore | none (manual burn) | caller persists preview |
| Startup reconciliation | `recover_incomplete_sagas()` (caller must call) | none | none (stateless) |
| DLEQ absent | accepted | accepted | accepted unless `requireDleq` |
| Keyset id verified | yes | no (dead code) | yes |
| Same-seed multi-device | not supported; multi-process-one-DB supported | silent | explicit warning, no protocol |


---

## 4. Audits, advisories, incidents, bug classes

**Provenance:** a sub-agent did this search (web, GitHub, advisory databases). Its scratch notes are in `/tmp/cw-invariants/audits/`: empty GitHub/OSV advisory query results (`cdk.json`, `npm.json`, `pip.json`, `rust.json` are all `[]`), a Delving Bitcoin page (`delving/d.md`) and the ePrint PDF (`eprint/p.pdf`). The items below are as it reported them. I could not re-open the GitHub issues myself because `gh` is not authenticated here, so check the issue numbers before quoting them as fact.

### 4.1 Formal audits
- **None found** for cdk, nutshell or cashu-ts by any auditor.

### 4.2 Advisories / CVEs
- **CVE-2025-65548** is the only Cashu CVE found. It is **mint-only**, with no wallet impact.
- GitHub Security Advisory and OSV queries for the cashubtc repos returned nothing for wallets (empty results in `audits/*.json`).

### 4.3 Disclosures that bear on wallet derivation
- **Conduition, NUT-13 keyset-ID residue collision theft** (https://conduition.io/code/cashu-disclosure/):
  - Legacy BIP32 derivation reduces the keyset id `mod 2^31-1` (legacy/13.md:257-262). Two keysets whose ids collide after that reduction derive the **same secrets** for the same counter.
  - A malicious or careless mint can use this to make a wallet reuse secrets across keysets, and so steal or invalidate funds.
- **floppy, same-mint cross-unit variant:** the same collision between keysets of different units at one mint.
- **What this adds to our invariants (K7, below):** "per-keyset counter" (C5) is not enough on its own. The derivation domain must be injective over every keyset the wallet uses, across mints and across units.

### 4.4 Bug reports and incidents in mature wallets
| Item | Class | What it supports |
|---|---|---|
| **cdk#2308** | Treat "outputs already signed" and "already spent" as indeterminate rather than failed, so input proofs are kept | Matches `is_definitive_failure`, which classes 11001 and 11003 as ambiguous (§2.2). Supports L4 and A4. |
| **cdk#3082** | Verify the keyset id against the keys | Supports K3. |
| **cashu.me#614** | About **21k sats lost** because outputs and blinding data were kept **only in memory** while a request was in flight | Supports P3 and L1 (persist before send). |
| Counter-reuse incidents in **Minibits, eNuts, cashu.me and cdk** (the agent reported the class; the individual links are not in its notes) | Counter reuse after restore, crash or migration ("outputs have already been signed") | Supports C1–C3. Matches the CDK CHANGELOG history (v0.6.0 counter overwrite, v0.12.0 off-by-one migration) and nutshell's mint-path quirk. |

### 4.5 Multi-device / same seed
Using one seed in several wallets at the same time is **explicitly unsupported** in three places:
- nutshell 0.13.0 release notes;
- Minibits issue #200;
- cashu-ts `docs-src/deterministic_counters.md:79-111`.

No source describes a coordination protocol, which agrees with §1.9 and fault F6.

### 4.6 Academic
- **ePrint 2026/2174** (PDF in `audits/eprint/`) finds that Cashu incidents are **compositional**. They come from combinations of keyset rotation, recovery and multi-mint identity, not from single-operation bugs.
- **Implication:** test the invariants under combined faults, for example rotation during recovery, or restore while a second device is active. Testing each fault on its own is not enough.

### 4.7 Searched, nothing found
- Published post-mortems from Macadamia or Nutshell maintainers.
- A formal audit of any wallet library.
- Any NUT text on multi-device counter coordination.


---

## 5. (a) Candidate invariants

Each invariant: statement — *why / how to test* — tags. "Ours" means no external source states it; it is derived from the sources' mechanics.

### 5.1 Secrets and counters

- **C1. No (keyset, counter) pair is ever handed out twice by this installation.** Reservation is an atomic `counter += n RETURNING` in durable storage, committed **before** any blinded message derived from it leaves the process. *Test:* kill the process at every await point between reserve and send; restart; assert the next reservation starts above every counter previously derived. — [SPEC-implied: mint stores every `B_` and returns 11003, legacy/09.md + error_codes.md] [CDK `increment_keyset_counter`, `issue/saga/mod.rs:418-441`] [INCIDENT counter-reuse reports in Minibits/eNuts/cashu.me/cdk, §4.4] [TS `CounterSource.ts:30-41` "Reserve and persist atomically, and never roll a cursor back"] [INCIDENT-class: nutshell mint path bumps after success, `wallet.py:673-696`; CDK v0.6.0 counter overwrite, v0.12.0 off-by-one migration]
- **C2. Counters are monotone non-decreasing; nothing ever sets a counter lower** (not compensation, not restore, not keyset refresh, not a migration). *Test:* property test over random op/failure sequences: counter sequence per keyset is non-decreasing. — [CDK `issue/saga/compensation.rs:6-10`] [TS "never roll a cursor back"] [NUTSHELL restore revert can undercount, `wallet.py:1461-1468`]
- **C3. Counter meaning is fixed: the stored value is the next unused index.** Every reader/writer agrees (off-by-one between "last used" and "next free" is a reuse bug). — [CDK v0.12.0 migration "increment keyset counters by 1 for existing keysets with counter > 0"]
- **C4. A counter range burned by a failed/ambiguous request is never re-issued; gaps are acceptable, reuse is not.** — [CDK compensation comment] [TS]
- **C5. Counters are per keyset id (full id), and survive keyset version changes and keyset deactivation.** — [SPEC-MUST legacy/13.md:19, :255]
- **C6. Gaps are bounded: the distance between the highest counter that has a mint signature and the next counter this wallet will use stays below the restore gap tolerance (≤ 200 for NUT-13 100×3; ≤ 50 if the user may restore in nutshell).** Every gap-creating event (burned ranges, restore overshoot, blank outputs not filled, manual bumps) counts toward it. — [OURS, from legacy/13.md:324-334 + CDK additive restore `mod.rs:944-953` + nutshell defaults `wallet.py:1425`]
- **C7. Separate counters per derivation domain** (proof secrets per keyset, NUT-20 quote keys, P2PK keys), each with C1/C2. NUT-20 quote keys must advance on *every* quote request because nothing detects their reuse. — [SPEC-SHOULD legacy/20.md:42,60] [TS `CounterSource.ts:36-40`] [CDK `DerivationCounterNamespace`, `mod.rs:1180-1205`]

### 5.2 Crediting and accounting

- **A1. A proof is identified by `Y = hash_to_curve(secret)`; the store has at most one row per `Y`, and the balance is Σ amount over rows in state Unspent.** Crediting the same proof twice is impossible by construction. — [CDK `y BLOB PRIMARY KEY`, `balance.rs:17`]
- **A2. Re-inserting a known proof never regresses its state** (Spent/Reserved/Pending must not become Unspent via an upsert). — [CDK upsert overwrites state, `cdk-sql-common/.../mod.rs:760-800`; restore filters known Ys, `mod.rs:846-870`]
- **A3. A proof enters the balance only after the mint's signature for *our* blinded message has been validated:** count matches, amount matches (or blank), keyset id matches request, DLEQ verified if present, keyset id verified against keys. — [SPEC-MUST legacy/12.md:130; SPEC-SHOULD legacy/02.md:19] [CDK `blind_signature.rs:14-72`] [TS `OutputData.ts:241-262`]
- **A4. Inputs of an operation leave the balance (Reserved) before the request is sent and only return to Unspent after a *definitive* negative outcome** (definitive error, NUT-07 UNSPENT after the op's request window, melt quote UNPAID/FAILED with no payment proof). Ambiguous outcomes keep them reserved. — [CDK `is_definitive_failure`, `error.rs:703-790`; melt payment-proof guard `melt/saga/mod.rs:1035-1065`] [NUTSHELL counter-example: melt exception un-reserves, swap never reserves]
- **A5. Conservation per operation:** for a completed op, `Σ inputs = Σ outputs + fees (+ paid amount for melt)` using `ceil(Σ ppk/1000)`; for a pending op, the inputs are accounted as pending, not lost and not spendable. — [SPEC-MUST legacy/02.md:45-58]
- **A6. History records are keyed by operation id and upserted** (replaying recovery cannot create a second transaction). — [CDK `TransactionId::from_saga_id`, upsert]
- **A7. A mint quote's local accounting only moves forward** (`updated_at`, `amount_paid`, `amount_issued` never decrease; reject `issued > paid`). — [SPEC-MUST legacy/04.md:89] [CDK `issue/mod.rs:144-180`]
- **A8. Restored proofs are credited only if NUT-07 says UNSPENT (or PENDING, held as pending) and their Y is not already stored.** — [SPEC legacy/13.md:320-322] [CDK `mod.rs:846-923`] [TS restore checks state first]

### 5.3 Restore completeness

- **R1. Restore scans every keyset of every known mint and unit, active and inactive**, from counter 0. — [CDK v0.16.0 fix #1753; TS `restoreAll`; nutshell scans all]
- **R2. Stop rule is "N consecutive empty batches" where the reset happens on any hit**, with N×batch ≥ the wallet's own maximum gap (C6). — [SPEC legacy/13.md:324-334] [NUTSHELL non-consecutive counter bug]
- **R3. Signatures are matched to requests by `B_`, not by position**, and the response must be a subset of what was requested. — [CDK `mod.rs:770-818`]
- **R4. After restore, counter := max(current, highest_signed + 1)** (max, not add; and "signed" includes spent). — [SPEC "last successful restore + 1"] [TS `advanceToAtLeast`] [CDK uses add — see open question Q2]
- **R5. Restore is idempotent and safe on a live wallet**: running it twice, or on a wallet with pending operations, changes nothing that an owning operation holds. — [CDK `mod.rs:690-697`]
- **R6. Restore depends on knowing which mints**: the mint list must be recoverable from the phrase (NUT-27) or stated as not recoverable. — [SPEC 27.md:7]
- **R7. Funds at a mint without NUT-09 are not restorable from the phrase; the UI/API must say so** (and an ambiguous op at such a mint without NUT-19 may be unrecoverable). — [SPEC legacy/09.md optional, 19.md optional] [CDK `/restore` 4xx => `Unavailable`, swap then marks inputs spent and tells user to run restore, `swap/saga/resume.rs:219-245`]
- **R8. A paid-but-unminted quote is recoverable after DB loss only with its quote id** (NUT-20 key re-derivable by scan; no quote enumeration endpoint). Persist quote ids durably *before* showing the payment request. — [CDK `examples/restore-mint-quote.rs:1-12`] [v3 13.md:57] [SPEC-MUST legacy/04.md:93 quote id is secret]

### 5.4 Operation liveness and termination

- **L1. Every operation is durably logged (intent + counter range + exact outputs + input Ys) before its first network call, and the log state is advanced to `Requested` before the call.** — [CDK saga, `swap/saga/mod.rs:216-224`, `melt/saga/mod.rs:868`] [TS "persist the preview"]
- **L2. Every logged operation reaches a terminal state (Completed / Compensated / Abandoned-with-reason) or stays visibly pending with a stated reason (mint unreachable, payment pending).** No silent wedge; "skipped" sagas are retried on a schedule, not only at startup. — [CDK `RecoveryReport{recovered, compensated, skipped, failed}`, `recovery.rs:47-90`; README "Required" startup call]
- **L3. Recovery decision table is a pure function of (local state, mint answers)**: before-request -> compensate; after-request -> (outputs already stored? done) -> replay (NUT-19) -> NUT-07 on inputs (SPENT -> /restore outputs; UNSPENT -> compensate; PENDING/unreachable -> wait). — [CDK `swap/saga/resume.rs:65-150`, `issue/saga/resume.rs`, `melt/saga/resume.rs:91-200`]
- **L4. 11003 "outputs already signed" and 11001 "already spent" are ambiguous, not failures** — route to L3, never to "release inputs and retry with the same outputs". — [CDK `error.rs:620-626`, test `swap/mod.rs:440-476`] [cdk#2308]
- **L5. Melts with an async method (onchain always; bolt11/12 with `prefer_async`) are monitored until terminal; a melt is never compensated while the mint reports a payment proof.** — [SPEC-MUST legacy/30.md:228, legacy/05.md:130] [CDK `melt/saga/resume.rs:155-175`]
- **L6. Concurrent operations on the same proofs are impossible: reservation is compare-and-set on (state=Unspent) with an owner id; compensation only releases proofs it owns and only while its log entry exists.** — [CDK `reserve_proofs` SQL, `saga/mod.rs:84-140`; optimistic `version`]
- **L7. Retries are bounded** (TTL from NUT-19, backoff) and only replay byte-identical requests. — [CDK `http_client.rs:291-370`] [TS ≤3 within TTL]

### 5.5 Quotes

- **Q1. Quote expiry never stops minting a paid amount** (`expiry` is a payment deadline only). — [SPEC-MUST legacy/04.md:87] [CDK warns only, `issue/saga/mod.rs:395-398`]
- **Q2. `expiry = null` means "no deadline", and BOLT12/onchain quotes are re-payable: they are never terminal; they leave the polling set only by explicit user archive, and are re-polled while `amount_paid > amount_issued` could still change.** — [SPEC legacy/25.md:132, legacy/30.md:147] [CDK 0.18.8 polling-set bug vs `main` fix, section 2.8]
- **Q3. Unpaid bolt11 quotes past expiry + grace stop being polled** (bounded work), but are kept so a late payment can still be claimed if the mint credits it (MAY, legacy/04.md:87). — [OURS]
- **Q4. Mintable amount = `amount_paid - amount_issued`; never request more.** — [SPEC-MUST legacy/04.md:122]
- **Q5. Quote ids and NUT-20 keys are secrets; never logged or exposed to third-party callers.** — [SPEC-MUST legacy/04.md:93]
- **Q6. Onchain: never send below `min_amount`, never after `expiry`.** — [SPEC-SHOULD legacy/30.md:52,155; sub-min UTXOs are lost, 30.md:90]
- **Q7. Melt quote: `fee_index` fixed once chosen; change outputs count = `max(ceil(log2(x)),1)` with deterministic counters recorded so change is restorable.** — [SPEC-MUST legacy/30.md:241, legacy/08.md:15-45]

### 5.6 Keysets

- **K1. New outputs only on keysets the mint currently reports `active`; on 12002 refresh and retry with fresh counters at most once.** — [SPEC-MUST legacy/02.md:25,35] [CDK `keysets.rs:98-150`]
- **K2. Inputs from inactive keysets remain spendable and are preferentially swapped out; before `final_expiry` all proofs on that keyset are rotated.** — [SPEC-SHOULD legacy/02.md:35,126-128]
- **K3. Keyset ids are recomputed from keys (+unit, fee, final_expiry) and mismatches rejected.** — [SPEC-SHOULD legacy/02.md:19] [CDK, TS; nutshell dead code]
- **K4. Keyset refresh never touches counters** and never deletes a keyset that still has proofs or counters. — [CDK v0.6.0 fix] [nutshell soft-delete rule]
- **K5. Change/blank signatures on a since-deactivated keyset are accepted.** — [SPEC-MUST legacy/08.md:141]
- **K7. The derivation domain is injective across every keyset the wallet uses (all mints, all units):** refuse, or isolate under a separate seed scope, any keyset whose derivation input collides with one already in use. For legacy v1 (`00…`) ids that means `keyset_id_int = id mod 2^31-1`; for v2 it means the full id. — [AUDIT/INCIDENT Conduition NUT-13 residue-collision disclosure; floppy cross-unit variant] [SPEC legacy/13.md:257-262]
- **K6. Fee for a transaction uses each input's own keyset fee.** — [SPEC legacy/02.md:63]

### 5.7 Persistence and crash safety

- **P1. Write-ahead ordering per op:** (1) reserve counters (commit), (2) reserve inputs + write op log with outputs (commit), (3) send, (4) in **one** DB transaction: insert outputs, mark inputs Spent, close op log, write history. — [CDK saga; CDK finalize is two calls, `swap/saga/mod.rs:381-390` — we can do better]
- **P2. Every crash point between steps is covered by a resume rule (L3).** *Test:* crash-injection at each await. — [CDK recovery tests `recovery.rs:787-1700`]
- **P3. Secrets/blinding factors needed to unblind in-flight outputs are re-derivable from (seed, keyset, counter range)** — never only in memory. For non-deterministic outputs (P2PK-locked sends, random secrets) the full output data is persisted before sending. — [CDK counter range in saga] [TS "persist the preview"] [INCIDENT cashu.me#614: ~21k sats lost, outputs only in memory]
- **P4. Spent proofs are marked, not deleted, until the op log is closed.** — [CDK]

### 5.8 App (third-party caller) isolation

No source addresses this. CDK/nutshell/cashu-ts are single-tenant libraries. Candidate invariants (all **[OURS]**):
- **I1.** A caller sees only operations it created (by op id) and its own amounts; it cannot enumerate proofs, quotes, quote ids, counters, or other callers' history.
- **I2.** A caller cannot cause another caller's operation to be compensated, retried, or reassigned (ownership = op id; mirrors CDK's `used_by_operation`).
- **I3.** All spends require the user's approval path; a caller cannot obtain bearer tokens without an explicit send operation that reserves and records them.
- **I4.** A caller's crash or abandonment cannot wedge the wallet: ops it started are recovered by the wallet, not by the caller (contrast CDK: `recover_incomplete_sagas()` is caller-invoked; cashu-ts: all state is caller-owned).

### 5.9 Phrase secrecy

Sources only say "stores in a secure place" (13.md:15) and that the seed also derives NUT-27 Nostr keys, NUT-20 quote keys and P2PK keys. Candidates:
- **S1.** The phrase/seed never leaves the wallet process: not in logs, errors, IPC responses, crash dumps or history. [OURS; CDK `escape_log_value` is about injection, not secrecy]
- **S2.** Anything derived from the seed that is a bearer secret (quote ids, NUT-20 keys, P2PK keys, unspent proof secrets) is treated with the same care. [SPEC legacy/04.md:93 for quote ids]
- **S3.** Showing the phrase for backup is an explicit user action and carries the multi-device warning (section 6). [OURS; TS warns developers only]

---

## 6. (b) Fault model

| # | Fault | Who | Explicitly handled by mature wallets? | Notes / source |
|---|---|---|---|---|
| F1 | Request sent, response lost (timeout, connection reset, app killed) | network/process | **CDK: yes** (saga + replay + NUT-07 + /restore). **TS:** if app persisted preview. **nutshell:** no (manual burn; mint path loses counter) | legacy/09.md purpose; 19.md |
| F2 | Mint returns 5xx after committing | mint | CDK: treated as ambiguous, same as F1 | `error.rs` 5xx ambiguous |
| F3 | Mint returns 4xx / spec error | mint | CDK: definitive -> compensate; 11001/11003 deliberately *not* definitive | `error.rs:703-790` |
| F4 | Process crash at any point between steps | process | CDK: yes, via `recover_incomplete_sagas()` **if the app calls it** | README |
| F5 | Two processes on one DB | process | CDK: yes (CAS + optimistic lock). TS: shared CounterSource required | `saga/mod.rs:1-27`; deterministic_counters.md:79-111 |
| F6 | **Second device on same phrase, separate DB, concurrent use** | second device | **No wallet supports it.** CDK: only "gaps from multi-device usage" in a restore test. cashu-ts: explicit "overlapping counter ranges … 'outputs have already been signed'". nutshell: silent. Consequences: (i) 11003 when both use the same counter (no loss: op is ambiguous -> NUT-07 says inputs unspent -> compensate; fresh counters next time); (ii) **the other device's proofs are invisible** until restore; (iii) both can spend the same proof -> 11001 on the loser; (iv) gaps grow and can exceed the restore window. | §1.9, §4 |
| F7 | Second device used, then this device resumes (sequential) | second device | Partly: restore + `advanceToAtLeast` (TS docs), CDK restore. Requires the user to run restore. | TS restore_proofs.md:15-22 |
| F8 | Mint rotates keyset mid-operation | mint | CDK: refresh + single retry on 12002; mint MUST sign accepted outputs with their keyset | legacy/02.md:29; `keysets.rs:98-150` |
| F9 | Mint deactivates keyset; later `final_expiry` | mint | Spend inactive OK; rotation before final_expiry is SHOULD; no wallet found that schedules it | legacy/02.md:35,126 |
| F10 | Mint lacks NUT-09 | mint | CDK: restore 4xx => `Unavailable`; swap recovery then marks inputs spent and tells user to run restore (which also fails). **Not handled**: funds from a lost response are unrecoverable. | `recovery.rs:469-490`, `swap/saga/resume.rs:219-245` |
| F11 | Mint lacks NUT-19 | mint | CDK/TS: no automatic replay; fall back to NUT-07 + /restore | `http_client.rs:291-370` |
| F12 | Mint lacks NUT-07 | mint | CDK: state check fails -> saga **Skipped forever** (never resolves). Not handled. | `swap/saga/resume.rs:120-130` |
| F13 | Mint omits DLEQ | mint | Accepted by all three (TS can require) | legacy/12.md |
| F14 | Mint returns wrong amount/keyset/count in signatures | malicious mint | CDK and TS reject; nutshell partially | `blind_signature.rs` |
| F15 | Mint returns a restore response with extra/foreign outputs | malicious mint | CDK rejects outputs not in the request | `mod.rs:770-818`, `recovery.rs:493-512` |
| F16 | Mint reports melt UNPAID but has a preimage/outpoint | mint/backend | CDK: keeps pending | `melt/saga/mod.rs:1035-1065` |
| F17 | Melt stuck PENDING for days | mint/LN | CDK: Skipped each recovery pass; no timeout to "failed" | `melt/saga/resume.rs:190-195` |
| F18 | Quote paid after expiry (late LN / late onchain) | payer | Spec MAY credit; CDK keeps quote pollable; nutshell CLI stops polling at expiry | legacy/04.md:87 |
| F19 | Re-payable quote (BOLT12/onchain) paid again later | payer | CDK `main`: yes; CDK 0.18.8: onchain drops out after first issue | §2.8 |
| F20 | Mint offline for long periods | mint | CDK: Skipped; funds stay reserved/pending | — |
| F21 | Local DB lost, phrase kept | user | Restore from 0 for every known mint/keyset; quotes need ids | §1.2, R8 |
| F22 | Clock skew | device | Nobody relies on local time except expiry display; CDK uses mint `updated_at` ordering | legacy/04.md:89 |
| F23 | Mint replays/reorders quote-status responses | network/mint | CDK ignores stale (lower `updated_at`/amounts) | `issue/mod.rs:171-180` |
| F24 | Third-party caller misbehaves (crash mid-op, floods, asks for secrets) | app | **No source.** | §5.8 |
| F25 | Mint is malicious about balances (rugs, refuses to sign, double-spend claims) | mint | Out of scope for all wallets (custodial trust) | Cashu trust model |

**Explicitly not supported anywhere we looked:** concurrent same-phrase multi-device use with independent stores (F6), mints without NUT-09 for recovery (F10), mints without NUT-07 for ambiguity resolution (F12), timeouts that convert a stuck PENDING melt into failure (F17).

---

## 7. (c) Simple designs to copy instead of clever recovery

1. **Burn, don't reuse (CDK + cashu-ts).** One atomic `counter += n RETURNING` before building outputs; never decrement; accept gaps. Removes every "roll the counter back on error" code path. Bound gaps instead (C6).
2. **Two-bucket error classification (CDK `is_definitive_failure`).** Definitive (validation, 4xx, known spec errors except 11001/11003) -> compensate now. Everything else -> leave reserved, go to recovery. No per-error retry logic.
3. **Write-ahead op log with exactly two persisted states (CDK sagas):** `Prepared` (nothing sent — always safe to compensate) and `Requested` (outcome unknown — resolve against the mint). Store counter range + exact `BlindedMessage`s + input Ys.
4. **One fixed recovery ladder (CDK `recover_or_compensate_swap`):** outputs already in DB? -> replay identical request (NUT-19) -> NUT-07 on inputs -> SPENT: `/restore` the stored outputs; UNSPENT: compensate; can't tell: wait. The same ladder serves crash, timeout, 11003 and second-device collisions.
5. **Melt = ask the quote, not the proofs** (CDK): any melt error -> GET melt quote; PAID finalize; UNPAID/FAILED compensate *unless a payment proof exists*; PENDING wait.
6. **Ownership column + CAS reservation** (`used_by_operation`, `WHERE state='UNSPENT'`); compensation only releases what it owns and only while its log entry exists.
7. **Restore never touches proofs it already knows** (CDK) and counter := max(current, last_signed + 1) (cashu-ts `advanceToAtLeast`; spec). Avoid CDK's additive form and nutshell's arithmetic revert.
8. **Verify every returned signature against the request** (count, amount, keyset id, DLEQ-if-present) in one function used by mint/swap/melt/restore/replay (CDK `validate_mint_response_signatures`).
9. **Monotone quote merge** (ignore responses with lower `updated_at`/amounts) and "expiry is for paying, not for minting".
10. **Retry only byte-identical requests and only inside the NUT-19 TTL** (CDK/TS transports).
11. **Treat same-phrase multi-device as unsupported and say so**, rather than inventing counter sync (cashu-ts docs; nobody implements sync). Offer "restore/resync" as the explicit escape hatch.

---

## 8. (d) Open questions — sources disagree or are silent

1. **Gap tolerance across wallets.** Spec: 100 × 3 consecutive empty batches (≈200-299 counters). CDK: same. cashu-ts: 300 consecutive counters (+ overshoot). nutshell: 25 × 2 empty batches *total* (≤50). A CDK/cashu-ts wallet with a gap > 50 restored in nutshell loses funds. What gap bound do we promise, and do we restore with a larger window than we create?
2. **Counter after restore on a non-empty wallet.** Spec says "reset to last + 1" (a set). CDK adds `highest + 1` to the existing counter (`mod.rs:944-953`, unchanged on `main`), which can push the next output beyond a later restore's window. cashu-ts leaves it to the caller (`advanceToAtLeast` = max). Not reported upstream as far as we found; worth confirming with CDK maintainers.
3. **What "successfully minted" means for counter increments** (legacy/13.md:253). Spec wording suggests "after success" (nutshell's mint path does exactly that and is unsafe); all mature implementations reserve before sending. The spec should say "reserve before send, never reuse".
4. **Same phrase on two devices.** No NUT, no wallet supports it; only cashu-ts warns. Is the honest product answer "one active device per phrase; switching device = restore", and how does the wallet detect another device (11003/11001 on our own fresh counters/proofs are the only signals)?
5. **Mints without NUT-07 or NUT-09.** CDK's recovery either waits forever (no NUT-07) or gives up and marks inputs spent (no NUT-09). Should we refuse ambiguous-risk operations (or refuse the mint) when NUT-07/09 are absent? Spec is silent.
6. **NUT-19 TTL vs our recovery horizon.** If the TTL expires before we replay, replay may hit 11001/11003; we then depend on NUT-09. Do we require NUT-19 or NUT-09?
7. **Stuck PENDING melts.** No source defines a timeout after which a PENDING melt is treated as failed; CDK waits indefinitely. What does the UI do after N days?
8. **Quote expiry vs polling.** Spec: mint MAY credit late payments; nobody defines when a wallet may stop polling an unpaid bolt11 quote, or how long to keep reusable BOLT12/onchain quotes. CDK 0.18.8 vs `main` differ for onchain.
9. **DLEQ absent.** Spec MUST verify only "if included". All three wallets accept missing DLEQ by default. Do we require DLEQ for mints that advertise NUT-12 (cashu-ts `requireSigDleq`)?
10. **`final_expiry` handling.** Spec says the mint may drop nullifiers after it; no wallet we read schedules a forced rotation before it.
11. **Restoring PENDING proofs.** CDK stores restored PENDING proofs as pending without an owner and later releases them if the mint says UNSPENT; cashu-ts keeps them; spec only mentions deleting spent. If another device's melt is in flight, crediting them could double-spend attempts (harmless at the mint, confusing in the UI).
12. **App isolation and phrase handling** for third-party callers: no Cashu source addresses either.

13. **Keyset-id collisions (§4.3).** It is unclear whether CDK 0.18.x rejects colliding keysets across mints or units. We did not check that code path. If it does not, K7 has to be enforced in our layer.
14. **Compositional testing (§4.6).** Which fault combinations do we test (rotation during recovery, restore while a second device is active, a NUT-09-less mint plus a lost response)? No source gives a test matrix.
