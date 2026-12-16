# Cashu Wallet: invariants

What this wallet guarantees, under which faults, and where each guarantee is enforced and
tested. Written for wallet module 0.2.7 / UI 0.4.7; revised for 0.2.8 / 0.4.8 after the
0.2.7 design audit (findings H1–H3, M1–M5, marked "0.2.7 audit" in the code), and for
0.2.9 / 0.4.9 after the 0.2.8 re-audit (findings #1–#8, marked "0.2.8 audit").

Sources: [research/cashu-wallets-2026-12.md](research/cashu-wallets-2026-12.md) ("research"
below). It reads the NUTs (`legacy/`, the binding text for cdk 0.18.x), CDK 0.18.8, nutshell,
cashu-ts, and published audits and incidents. Ids like C1, A3 and F6 refer to its §5
(invariants) and §6 (fault model). A guarantee with no prior art is marked **ours**.

## 1. Guarantees

### Counters and secrets (NUT-13)

1. **No counter is used twice** (research C1, C4). The counters for new outputs are reserved
   and written to disk, in the same state change that writes the operation down, before any
   request leaves the wallet. A counter whose outputs the mint may have signed is never handed
   out again. A counter is reused only after `/v1/restore` confirms that the mint never signed
   it (decision 3).
2. **Counters never go down** (C2). Restoring sets the counter to
   `max(current, last signed + 1)` and never adds to it (R4, decision 2). Neither a keyset
   refresh nor a phrase lookup sets a counter lower, and a lookup never steps it back over
   free counters below it (they stay in the pool). Outside a lookup the counter steps back only
   over given-back counters at its very top, which is using them again under guarantee 1's
   rule (the mint confirmed them unsigned and no operation holds them); nothing else lowers it.
3. **Gaps stay below what any restore crosses** (C6, open question 8.1). Per keyset, the
   counters below the highest signed one that may end up unused stay below 190: those held by
   unfinished operations, those given back, and those let go of. That keeps a gap inside
   nutshell-, CDK- and cashu-ts-style restore windows (NUT-13 sets 3 × 100). This wallet's own
   restore looks 5 × 100 ahead. `MAX_UNSETTLED = 180 < SPEC_GAP = 190 < 500` is checked at
   compile time. Apps get at most 60 of those counters, and the user's largest operation always
   fits. A lookup rebuilds the pool of free counters only up to what `MAX_UNSETTLED` leaves next
   to held and lost ones (the highest are kept; the others are holes the mint already has and
   stay unused). **ours** (the number)
4. **Counters are per full keyset id** and survive deactivation (C5).
5. **Derivation inputs never collide** (K7). The wallet refuses a keyset whose NUT-13
   derivation input equals that of a keyset it already knows, whether at another mint, in
   another unit at the same mint, or inactive. For a `00…` id the input is
   `first 8 bytes mod (2^31 − 1)`; for a `01…` id it is the whole id. The check runs when a
   mint is added (by the user, or by itself from a received token), on every keyset refresh and
   on restore. The inputs of every keyset the wallet ever knew are kept in an append-only set
   (`State.derivations`): removing a mint or replacing its keyset list doesn't forget them.
   (Conduition's NUT-13 disclosure, research §4.3.)

### Crediting and accounting

6. **A coin is held once** (A1). Proofs are keyed by secret. Crediting skips any coin the
   wallet already holds, has under way, or has out in a token (`all_secrets`).
7. **A coin enters the balance only after its signature is checked** (A3). This covers the
   count, the amount, the keyset and the DLEQ. Since the mint must support NUT-12 (decision 9),
   every signature carries a DLEQ proof, and it is required. A received coin that carries a
   DLEQ proof must prove the mint's key; an incomplete proof doesn't parse.
8. **Inputs leave the balance before the request and come back only after a definitive
   refusal or the mint's own word** (A4). Definitive means a 4xx refusal other than 11001,
   10002, 11003, 11005, 11008, 20005 or 20006, and not worded as "pending". The mint's word
   means NUT-07 says UNSPENT, or a melt quote is UNPAID with no proof of payment (guarantee
   15). A timeout, a 5xx, a 429, a lost answer, "already spent", "already signed" or "pending"
   never releases anything; those go to the recovery ladder (guarantee 13).
9. **Change is never more than what was left** of the inputs (A5): a melt's change above
   `inputs − amount` is not taken.
10. **Restored coins the mint holds as PENDING are held, not credited** (A8, open question
    8.11, decision 11). The wallet credits them once NUT-07 says UNSPENT and drops them once it
    says SPENT. This holds on every path that takes in coins found with NUT-09: a phrase lookup
    (`held`), an operation's outputs fetched again (`restore_op`: the operation waits), and a
    payment's change fetched again (`finish_melt`: the payment waits).

### Restore

11. **Restore scans every keyset of every named mint**, active and inactive, from counter 0.
    It stops after 5 empty batches of 100 in a row (R1, R2). It matches signatures to requests
    by `B_` and accepts only a subset of what was asked (R3).
12. **Restore is safe on a live wallet** (R5). It runs under the mint's lock, never takes in a
    coin the wallet already knows, and holds back coins out in tokens.

### Operations

13. **One recovery ladder** (L3, research §7.4). The operation is written down first. Then the
    same request is sent again (no NUT-19 is needed: the mint serves it again). Then NUT-07 on
    the inputs: SPENT leads to `/v1/restore` on the outputs, UNSPENT releases them (guarantee 8),
    and PENDING or no answer means waiting.
14. **Every operation ends or waits where the user can see it** (L2). An operation that waits
    is one of these: a top-up invoice nobody has paid, a Lightning payment the mint reports as
    PENDING (decision 7), or a mint marked "phrase used elsewhere" (decision 4). The 120 s loop
    retries the rest.
15. **A melt is never failed while the mint may still pay it** (L5, F16, F17). PENDING waits
    with no time limit. UNPAID releases the coins only if NUT-07 says they are unspent.
    **F16: a melt the mint shows a proof of payment for (`payment_preimage`, `payment_proof`) is
    paid, whatever its `state` says.** Its coins never come back and a move's invoice at the
    other mint is kept. It is finished as paid (change fetched) once NUT-07 says every coin is
    spent; until then it waits, visibly, as CDK's melt saga does. The proof is checked before
    the state, so PENDING with a proof and every coin spent is finished too (0.2.8 audit, #5).
    Only a non-empty preimage string or a non-empty `payment_proof` (string or object) counts;
    `false`, `0`, `""`, `[]` do not (#6).
    **The proof is sticky** (0.2.8 audit, #1; 0.2.9 audit, F1): every answer's proof is
    written to the operation (`Melt.proof`, with `proven_at`) by `keep_proof` before anything
    acts on that answer — a PAID answer whose change can't be fetched yet included. From then
    on the payment is never made again nor failed, whatever a later answer says or leaves out.
    It ends only when it is paid (the coins spent, its change taken in). The user's **Finish as
    paid** (`finish_proven`, offered only after `HAND_FINISH_AFTER_MS` = 10 min since the
    proof, 0.2.9 audit F4) counts it as paid without waiting for the change: a move's invoice
    is marked paid, the history says paid. The payment itself stays (`Melt.by_hand`), keeping
    its coins out of the balance and out of any restore, and its blank outputs' counters held
    and counted in the gap budget (0.2.9 audit, F2/F3); change the mint signs later is taken
    in by the normal run, which then ends it.
    Refusals that say the payment is under way ("Quote is pending" 20005, "Token is pending"
    11005, or such words) never lead to the coins coming back (#3).
16. **Quotes** (Q1–Q4): a paid quote is always minted, whatever its expiry. The wallet drops an
    unpaid bolt11 top-up only when the mint explicitly answers UNPAID with nothing paid
    (`amount_paid` 0 or absent) after the quote's expiry (decision 8). This holds for the
    periodic clean-up and for removing a mint, forced or not. A mint that can't be asked keeps
    the invoice, and so its entry. A quote the mint gave no expiry for counts as over, for a
    forced removal only, one day after the quote was asked for (`Mint.quote_at`; 0.2.8 audit,
    #4); the removal's answer warns that anything paid to such an invoice later is lost. The
    invoice of a move whose payment runs, at any mint, is never dropped by a removal (#2).

### Mints and keysets

17. **Mints must serve NUT-07, NUT-09 and NUT-12** (decisions 5/6/9). Without them the
    recovery ladder can't finish (F10, F12), so such a mint is refused when it is added, with
    the reason. NUT-19 is optional.
18. **New outputs only on a keyset the mint reports active** (K1). After a refusal of the
    outputs' keyset, the wallet refreshes the keysets and tries once more. Keyset ids are
    recomputed from their keys (K3).
19. **`final_expiry` is a warning** (K2, decision 10). The UI warns when a keyset the wallet
    holds coins on reaches its final expiry within 60 days.

### Apps (third-party callers) (I1–I4, **ours**)

20. An app spends only within a grant the user approved. It sees only its own grants and
    operations, never coins, quotes, counters or the phrase. The wallet, not the app, finishes
    or recovers whatever the app started. The bolt11 method is open to the user and to apps
    with a grant; other methods are not offered (decision 8).

### Phrase

21. The phrase never leaves the wallet except when the user asks to see it for backup (S1–S3).

## 2. Fault model

Handled (the fuzzer injects each of these; see §5):

| Fault (research) | Handling |
|---|---|
| Request lost before the mint (F1): timeout, 503, 429 | Ambiguous: the operation stays and is retried (guarantee 8) |
| Answer lost after the mint acted (F1, F2) | Recovery ladder (guarantee 13) |
| Crash between any two steps (F4) | Every step is written down before the request; the wallet reopens from its file |
| Mint refuses (F3) | Definitive refusals release inputs; ambiguous ones go to the ladder |
| Keyset rotation, also mid-operation (F8, F9) | Refresh and one retry; inactive coins stay spendable |
| No NUT-19 (F11) | Not needed: a repeated request is served again; NUT-07/09 settle the rest |
| No NUT-07 / NUT-09 (F10, F12) | The mint is refused (guarantee 17) |
| Hostile answers (F14, F15): forged or extra signatures, missing DLEQ, wrong keys, garbage | Rejected before any coin is credited (guarantees 7, 11) |
| Melt PENDING for any length of time (F17) | Waits, shown in the UI (guarantee 15) |
| Apps that misbehave (F24): forged, spent or foreign tokens, change that doesn't verify | Refused; refusals are rate-limited per app |
| Copied keysets / colliding derivation inputs (K7), also with a keyset of a mint since removed | Refused (guarantee 5) |
| Melt proven paid (preimage) but reported UNPAID or FAILED (F16), with the coins spent, held, or let go of | Never failed; finished once the coins are spent, else waits (guarantee 15) |
| Checkstate answers partial, empty, garbled, or a coin transiently PENDING | Decide nothing; PENDING coins are never credited (guarantees 8, 10) |
| Crash right before a request (after writing it down) or right after one | Reopened from the file; the ladder settles it |

Detected and stopped, not supported (decision 4):

| Fault | Handling |
|---|---|
| A second device on the same phrase (F6, F7) | The mint signed outputs this wallet had just derived. The wallet stops making outputs there and marks the mint "phrase used elsewhere". It tells the user to Skip ahead or restore. No automatic recovery. |

Out of scope: a mint lying about coin states or keeping funds (F25, the custodial trust
model), loss of both the device and the phrase, and clock-based attacks (F22: only quote
expiry uses the clock).

## 3. Decisions

1. **Gap budget: < 190 unused counters below the highest signed one, per keyset; our own
   restore looks 500 ahead.** NUT-13's window is 3 × 100. Staying under 190 means any wallet
   that follows the spec finds every coin. Our wider window covers gaps left by older versions.
   `SPLIT_MOST` went from 100 to 32 outputs, `MAX_UNSETTLED` from 400 to 180, and
   `MAX_UNSETTLED_APPS` from 160 to 60.
2. **Counter after restore = max(current, last signed + 1).** Adding, as CDK does
   (research open question 8.2), can push later outputs past a restore window.
3. **Reserve and persist before sending. Give a counter back only after `/v1/restore` confirms
   it was never signed; otherwise never.** Gaps are cheap and reuse is fatal (research §7.1).
4. **One active device per phrase.** When the mint answers "already signed" (11003, 10002,
   11008 or 20006) for outputs this wallet had just derived, the wallet stops. It marks the mint
   "phrase used elsewhere", says so, and offers Skip ahead (a `/v1/restore` probe past the
   other device's counters) or a restore. No wallet supports concurrent same-phrase use
   (research §4.5, open question 8.4); automatic recovery only hid the problem and grew gaps.
   This replaces the automatic phrase lookup ("rescan") after a collision.
5. **NUT-07 is required to add a mint.** Without it, an ambiguous operation can never be
   settled (F12).
6. **NUT-09 is required to add a mint.** Without it a lost answer loses the coins, and the
   phrase doesn't restore them (F10). The old handling for mints without NUT-09 is gone: the
   per-mint `nut09=false` marking and the "jump ahead without asking" skip. NUT-19 is optional
   (decision 5/6 make it unnecessary).
7. **PENDING melts wait indefinitely and are shown** ("Payment under way"). No source defines a
   timeout (open question 8.7), and failing a payment that later lands loses money.
8. **Methods: bolt11, for the user and for apps with a grant.** The wallet drops a quote only
   on an explicit UNPAID after the mint's expiry.
9. **DLEQ.** NUT-12 is required to add a mint, and `unblind` requires and verifies a DLEQ on
   every signature (missing or incomplete DLEQs are rejected). On received tokens, a coin that
   carries a DLEQ proof must verify. **Deviation:** a coin with no DLEQ is still accepted. This
   wallet's own tokens leave DLEQs out (`encode`), and so do nutshell's and Routstr's refunds.
   The swap that follows has the mint check every coin, so a coin without a DLEQ can't be
   credited unless it is real.
10. **final_expiry is a warning only** (shown 60 days ahead).
11. **Restored PENDING coins are held** (`MintEntry.held`) until NUT-07 says UNSPENT.
12. *(Kept from earlier rounds)* App receives use binary splits, and apps get a smaller counter
    share.
13. **K7 is enforced everywhere a keyset enters the wallet**: add_mint (user or token), keyset
    refresh and restore.
14. **CDK's error split** (`definitive()` in `wallet.rs`): only definitive errors release
    inputs. "Pending" refusals (11005, 20005) are ambiguous (0.2.7 audit).
15. **F16 as CDK does it** (0.2.7 audit): a proof of payment beats the state field. A mint
    that shows a preimage but has let go of the coins leaves the payment waiting rather than
    the wallet guessing (paying twice or dropping a paid move are both worse).
16. **No invoice is dropped on a transport error** (0.2.7 audit), even when the user forces a
    mint out.
17. **A proven payment the mint never finishes has a way out** (0.2.8 audit, deviation (a)):
    it waits, and after 10 min the UI offers "Finish as paid (give up change)", asked twice.
    Waiting forever with coins out of the balance and the mint unremovable was the
    alternative. A payment finished by hand doesn't keep its mint from being removed.
    **It is not deleted** (0.2.9 audit, F2/F3): forgetting it would free its blank outputs'
    counters for a restore to hand out again while the mint may still sign change on them
    (counter reuse), or leave them outside the gap budget. Kept, they stay held and counted;
    enough payments finished by hand fill the budget, and new outputs at that mint are then
    refused with that reason, never a gap a restore can't see past.
18. **A save counts only once renamed** (0.2.8 audit, #8; 0.2.9 audit, F5): `open` deletes any
    leftover temporary file, never adopts it. A save that didn't reach its rename was never
    reported done, so nothing acted on it. Once renamed, the new state counts as written even
    if syncing the directory fails (logged).
19. **No operation for a mint removed meanwhile** (0.2.8 audit, #7): `add_op_with` checks the
    mint inside the state change.
20. **Removing a mint keeps what its hand-finished payments hold** (0.2.10 audit): the
    payments themselves go with the mint, but their blank outputs' counters (per seed and
    keyset) and the coins they paid with go into `State.reserved`, append-only. A restore of
    the same phrase after the mint is added again neither frees those counters (the mint may
    still sign the old payment's change on them) nor credits those coins (the payment is
    proven, F16); `make_outputs` never hands one out. Reserved counters count in the gap
    budget only while their keyset's mint is in the wallet (that is when they sit below new
    coins there), and a counter leaves the record when a restore that runs to the end saw the mint
    signed it (used up, so no longer at risk of reuse). A restore interrupted after the
    batch that saw it, then resumed past that batch, leaves the counter reserved: a stale
    hold that only uses gap budget, never a reuse or a wrong credit (audit 2026-12-16, LOW). Change the mint signs on them later is not
    taken in by itself; a restore of the phrase finds it, as it is not reserved.

## 3a. Known limitations

- **R8 / C7, quote recovery from the phrase alone.** NUT-20 quote lock keys are random, not
  derived from the phrase, and quote ids live only in the wallet file. A top-up that was paid
  but not yet minted when the wallet file is lost can't be recovered from the phrase.
  Deriving the lock keys would not fix this on its own: mints offer no way to list quotes by
  key, so the quote id would still have to survive somewhere else. The quote id is written to
  the file before the invoice is shown (R8's "persist before showing"), so this only bites on
  loss of the file itself. Deferred.
- A mint that shows a preimage and keeps the coins unspent forever leaves the payment waiting
  (guarantee 15) until the user finishes it as paid. The coins stay out of the balance; the UI
  shows the reason and the button.
- **Payments finished by hand use up the gap budget until the mint signs their change.** If
  the mint never does, their blank outputs stay held for good (a few per payment, one per bit
  of the fee reserve): after about 30 of them at one mint, new outputs there are refused (with
  that reason) until the mint is removed. Coins such a payment holds that the mint let go of
  are not taken back.
- **Forcing out a mint with an invoice without an expiry** (an on-chain address, an offer)
  drops it a day after it was asked for, if the mint says nothing was paid. Anything paid to
  it afterwards is lost; the removal says so.

## 4. Invariant → code → test

Code is in `cashu_wallet_module/rust-lib/src/`. Unit tests live in `regress.rs` (as
`regress::…`) and `wallet.rs` (as `tests::…`). Live tests live in `tests/` and run against
local nutshell and CDK mints.

| # | Invariant | Enforced by | Tested by |
|---|---|---|---|
| 1 | No counter reuse (C1, C4) | `make_outputs` (reserve in the op's state change), `save` (fsync + rename), `verified_unsigned`, `give_back`, `abandon` | `tests::outputs_come_from_the_seed_and_never_reuse_a_counter`, `regress::counters_come_back_only_when_the_mint_says_unsigned`, `regress::a_refused_operation_reserves_no_counters`, fuzz C1 (mint-side: an output signed for one request, sent in another) |
| 2 | Counters monotone; restore = max (C2, R4) | `restore_mint` (`kp.signed_to.max(floor)`, `compact_with(…, false)`), `compact`, `skip_ahead` | `regress::after_a_restore_new_coins_never_reuse_the_phrases_counters`, `regress::a_lookup_does_not_rewind_below_an_operation_under_way`, `regress::a_restore_never_steps_the_counter_back`, fuzz C1 |
| 3 | Gap < 190 (C6) | `MAX_UNSETTLED`, `SPEC_GAP`, const asserts, `unsettled` (payments finished by hand included) | `regress::hand_finished_payments_fill_the_budget_not_a_gap`, `regress::a_hand_finished_payments_counters_stay_held_through_a_restore`, `regress::a_hand_finished_payment_stays_reserved_across_removing_its_mint` (`State.reserved`), `regress::counters_at_stake_are_capped_below_the_restore_gap`, `regress::concurrent_refusals_leave_no_gap_a_restore_cannot_cross`, `regress::failed_sends_leave_no_gap_a_restore_cannot_cross`, `regress::split_and_gap_fit_together`, fuzz R1 (pool rebuild capped in `restore_mint`) |
| 5 | K7 derivation collisions | `derivation_of`, `no_collision` (in `add_mint_as`, `refresh_keysets`, `restore_mint`), `State.derivations` + `remember_keysets` (append-only history), `overlap` | `regress::a_keyset_with_a_colliding_derivation_is_refused`, `regress::a_collision_with_a_removed_mints_keyset_is_refused`, `regress::the_same_keysets_under_another_url_are_refused`, fuzz (copycat and residue-colliding mints never added) |
| 6 | A coin held once (A1) | `add_coins`, `all_secrets` | `regress::coins_are_credited_once`, `regress::p6e_resume_credits_once`, `tests::an_operation_finished_twice_credits_once`, fuzz A2 |
| 7 | Signature/DLEQ checked before credit (A3) | `unblind`, `unblind_change`, `receive` (DLEQ on received coins), `missing_nuts` (NUT-12) | `regress::a_token_with_a_bad_dleq_is_refused`, `regress::a_forged_token_is_swapped_once_and_dropped`, fuzz A3 (hostile answers: forged C, stripped DLEQ, extra signatures, wrong keys) |
| 8 | Inputs released only on definitive refusal or NUT-07 (A4, L4) | `definitive`, `refused`, `pending_refusal`, `run_swap_at`, `run_melt`, `melt_failed` | `regress::pending_refusals_are_not_definitive`, `regress::a_pending_refusal_never_fails_a_payment`, `regress::a_lost_swap_answer_and_a_failed_lookup_keep_the_operation`, `regress::a_send_whose_answer_is_lost_is_kept_and_finished`, `regress::no_states_decide_nothing`, fuzz A1/A3 |
| 9 | Change ≤ what was left (A5) | `finish_melt` | `tests::a_hostile_fee_neither_overflows_nor_counts_past_the_cap`, fuzz A3 |
| 10 | Restored PENDING coins held (A8) | `restore_mint` (`held`), `restore_op`, `finish_melt` (NUT-09 change), `check_held` (startup and the 120 s loop in `glue.rs`) | `regress::restored_pending_outputs_are_not_credited`, fuzz A8 (no coin just answered PENDING is credited), fuzz R ("held coins never settled" at the end of every sequence) |
| 11 | Restore completeness (R1–R3) | `restore_mint` | `regress::coins_made_after_a_restore_are_found_by_the_next_restore`, `regress::a_long_lived_wallet_is_looked_up`, `regress::a_lookup_cut_short_resumes`, live `restore_live`, fuzz R1 (a fresh device restores every coin held) and A1 (every unspent coin of the phrase is held or out in a token) |
| 12 | Restore safe on a live wallet (R5) | `restore_mint` under the mint lock, `Restoring` guard | `regress::one_restore_at_a_time_and_no_coins_made_meanwhile`, `regress::a_rescan_does_not_credit_a_token_still_out`, `regress::a_settled_token_is_not_restored_and_is_forgotten_once_redeemed` |
| 13 | Recovery ladder (L3) | `run_swap_at`, `run_mint`, `run_melt`, `restore_op`, `verify_lost` | `regress::a_lost_swap_answer_and_a_failed_lookup_keep_the_operation`, `regress::a_paid_top_up_is_rekeyed_when_the_mint_cant_be_asked`, live `melt_live`, fuzz (lost answers + crashes) |
| 14 | Everything ends or waits visibly (L2) | `run`, `retryable`, `stuck`, overview `elsewhere`/`operations` | fuzz L (end of every sequence: only unpaid invoices or "phrase used elsewhere" mints may hold operations) |
| 15 | Melt PENDING waits (L5); proof of payment wins (F16), sticky; user's way out | `run_melt`, `keep_proof` (writes `Melt.proof` on every answer), `proven`, `melt_proven`, `melt_failed` (refuses a proven payment), `finish_proven` + `hand_finishable` (keeps the payment, `by_hand`), `finish_melt` (late change of a hand-finished payment), `payment_proven` / `proof_of` (`mint.rs`) | `tests::a_failed_payment_whose_coins_were_all_spent_is_paid`, `regress::a_melt_with_a_preimage_is_never_failed`, `regress::a_proof_once_shown_is_kept`, `regress::a_paid_answers_proof_is_kept_when_the_change_fails`, `regress::only_a_proven_payment_can_be_finished_by_hand`, `regress::a_fresh_proof_is_not_offered_for_finishing_by_hand`, `regress::change_after_a_hand_finish_is_taken_in`, `regress::a_pending_payment_with_a_proof_and_spent_coins_is_done`, `regress::only_a_real_proof_counts`, fuzz (PENDING across steps; F16: no coin of a proven payment back in the balance, no proven move invoice dropped; proofs hidden after the wallet saw them, sometimes with the coins let go of; finish by hand, then restores and late change; finish by hand, then remove, add and restore the mint) |
| 16 | Quotes (Q1–Q4) | `expire_quotes`, `remove_mint`, `quote_unpaid` / `quote_nothing_paid` (`amount_paid`), `USER_MINT_METHODS` (`glue.rs`) | `regress::a_quote_with_something_paid_is_never_unpaid`, `regress::a_live_unpaid_invoice_keeps_its_mint_even_forced`, `regress::a_mint_with_a_paid_top_up_is_not_removed`, `regress::open_quotes_are_bounded_and_expire`, `regress::quotes_without_expiry_are_never_over`, `regress::a_move_invoice_being_paid_is_not_expired`, `regress::removing_a_mint_keeps_a_move_invoice_being_paid`, `regress::a_forced_removal_counts_from_the_quote`, `tests::an_unpaid_move_is_dropped_after_a_day_unless_a_payment_runs` |
| 17 | NUT-07/09/12 required | `REQUIRED_NUTS`, `missing_nuts`, `add_mint_as` | `regress::a_mint_without_restore_is_refused`, fuzz (no-NUT-09 mint never added) |
| 18 | Active keysets only (K1, K3) | `active_keyset`, `refresh_keysets`, `outputs_refused`, `mint.rs keys()` (`verify_id`) | `regress::a_rotation_doesnt_drop_a_token`, `regress::coins_are_made_on_the_new_keyset_after_a_rotation`, `regress::a_paid_top_up_mints_past_a_rotation`, fuzz (rotation) |
| 19 | final_expiry warning | overview `finalExpiry`, UI | (UI only) |
| 4/dec. 4 | Second device detected, mint marked | `mark_elsewhere`, `park`, `make_outputs` (refuses at an `elsewhere` mint), `skip_ahead` | `regress::outputs_the_mint_already_signed_mark_the_mint_until_skip_ahead`, `regress::a_good_token_is_never_dropped_for_signed_outputs`, `regress::skip_ahead_goes_past_another_devices_coins`, fuzz C4 (no false "used elsewhere" with one device) |
| 20 | App isolation (I1–I4) | `grants.rs`, `spend`, `settle`, `reclaim`, `app_view`, `refused_lately` | `regress::an_apps_receive_makes_few_outputs`, `regress::an_apps_tokens_under_way_count_against_its_refusals`, `regress::an_app_with_no_grant_cannot_hide_later_coins_from_restore`, fuzz (forged and spent app tokens, forged change) |
| 21 | Phrase secrecy (S1) | `seed.rs`, `backup_phrase` | `regress::reasons_lose_bidi_and_secrets_stay_out_of_debug` |
| 22 | Crash-safe saves (CW-2, decision 18) | `save` (tmp removed on a failed rename), `open` (deletes a leftover tmp, never adopts it) | `regress::a_failed_save_comes_not_back`, `regress::a_leftover_temp_file_is_never_adopted`, `tests::an_interrupted_save_is_dropped_and_modes_are_tightened`, fuzz (crashes) |
| 23 | No orphan operations (decision 19) | `add_op_with`, `prepare_melt` | `regress::no_operation_for_a_mint_removed_meanwhile` |

## 5. The fuzzer

`rust-lib/src/fuzz.rs` is a model-based randomized test. A mock of two mints injects
faults: requests lost before they arrive (timeouts, 503, 429) and answers lost after the mint
acted. Some lost answers come with a crash, and so do some lost requests (a crash right after
the wallet wrote down what it was about to ask): every request follows a write, so both sides
of every persist/await boundary are hit. After a crash the wallet is reopened from its file.
The mock also rotates keysets, runs a second device on the same phrase, never replays (no
NUT-19), and sends hostile answers: forged or extra signatures, stripped DLEQ, wrong keys and
garbage, and checkstate answers that are partial, empty, garbled or say a coin is PENDING
for a moment. Apps hand in forged and spent tokens. A copycat mint serves another mint's
keyset, another lists a keyset whose derivation residue collides with one the wallet knows,
and one mint lacks NUT-09. The mint itself leaves payments PENDING, pays them later, fails
them, or pays them and shows the preimage while calling them UNPAID or FAILED (F16), with the
coins spent, still held, or let go of. Later it may stop showing a proof the wallet has
already seen (0.2.8 audit), and the user sometimes finishes a proven payment by hand. Operations: top-up (paid or not), send, receive (our own token, outside tokens), melt,
move, app spend / settle / reclaim, restore, skip ahead, remove mint, add mint, retry all.

After every step it checks:
- **C1**: the mint never sees an output it signed for one request in another request;
- **A2**: no coin is held twice;
- **A3**: every coin in the balance is one the mint signed and holds as unspent;
- the balance equals the sum of the coins held;
- **C4**: no mint is marked "phrase used elsewhere" while only one device is in use;
- **A8**: no coin the mint just answered PENDING is newly credited;
- **F16**: no coin of a payment the mint proved paid is back in the balance.

At the end of every sequence, with the faults off and the mint settling its payments:
- **L**: every operation is finished, or waits visibly (an unpaid invoice, a mint marked
  "phrase used elsewhere", or a payment proven paid whose coins the mint let go of);
- **F16**: no invoice a proven payment paid is dropped unissued;
- **R**: no restored coins are left held;
- **R1**: a fresh device restoring the phrase finds every coin held;
- **A1**: every unspent coin of the phrase is held by the wallet or is out in a token (change
  signed on a hand-finished payment's blank outputs counts as held: that payment takes it in).

With a second device or a wallet file put back from an old copy (decision 4: detected, not
supported), R1 and A1 are checked in a weaker form that still holds: R1 for coins the mint
holds as unspent at mints not marked "phrase used elsewhere", A1 for coins neither device
accounts for.

Runs are replayable: the mint keys, the phrase, every choice and every fault come from the
seed. `FUZZ_ITERS` (default 24, under a minute) sets the number of sequences, `FUZZ_STEPS`
(default 30) the steps per sequence, `FUZZ_SEED` the first seed, and `FUZZ_ONE=<seed>` replays
one sequence with every step printed. Seeds that once failed are replayed by
`fuzz_seeds_that_failed`.
