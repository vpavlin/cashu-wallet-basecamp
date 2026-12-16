# CASHU-WALLET-INTENTS (draft)

A Cashu e-cash wallet profile of **Action Intents**
([logos-lips#601](https://github.com/logos-co/logos-lips/pull/601), `docs/identity/raw/action-intents.md`,
raw). It is written against that PR's text as of 2026-12-16 and follows its structure: for each
intent, the effect schema, what the wallet fills in, the materialization, the disclosure and the
receipt.

Status: **draft, not implemented.** Cashu Wallet provides no intents yet (`cashu_wallet_ui`
declares `provides: []`). This document is what it would provide, and it records where the
envelope fits e-cash and where it doesn't (see the end).

## Why a profile

Cashu Wallet already serves other apps, through module calls under a *grant*: an app asks for an
allowance, the person approves it once in the wallet, and the app then spends within it with no
prompt per payment (`request_grant`, `spend`, `settle`, `reclaim`; see the README). That is a
**standing approval**, which Action Intents leaves out of scope ("a signer's policy"). Routstr uses
it to pay per answer.

What has no standard path today is the **one-off action** an app asks the person to approve:
- pay this Lightning invoice;
- give me a token worth N;
- take in this token;
- give me an invoice to be paid at.

Those are the intents below. With a profile, an app raises them without knowing which e-cash
wallet the person uses.

## Encoding

As Action Intents, plus:

| Value | Encoding |
| --- | --- |
| Mint | The mint's URL, `https://…` without a trailing slash. Cashu has no CAIP-2 namespace. |
| Unit | The Cashu unit, e.g. `sat`. |
| Amount | A string of decimal digits in the unit. |
| Token | A Cashu token in its text form (`cashuB…`, NUT-00). |
| Invoice | A BOLT-11 payment request. |

A provider refuses a value it cannot parse with `bad_request`. Every prompt names the mint and
the unit.

## The intents

| Intent | Effect schema | Moves value | Materialization | Requester can compute it |
| --- | --- | --- | --- | --- |
| `cashu.invoices.pay` | `cashu.melt.v1` | out | the invoice's payment hash | yes |
| `cashu.tokens.send` | `cashu.send.v1` | out, to the requester | none | — |
| `cashu.tokens.receive` | `cashu.receive.v1` | in | none | — |
| `cashu.invoices.request` | `cashu.invoice.v1` | in, once paid | none | — |

### `cashu.invoices.pay`

The wallet pays a Lightning invoice from one of its mints (NUT-05 melt).

```cddl
cashu-melt = { schema: "cashu.melt.v1", invoice: tstr, ? mint: tstr, ? unit: tstr, ? maxFee: tstr }
```

- `mint` absent: the person chooses among mints that can pay it.
- **Provider-filled:** the inputs, the fee reserve within `maxFee`, the blank outputs for change.
- **Materialization:** the payment hash from the invoice. A requester can compute it, so it sends
  `expect.materialization`, and the provider refuses a different invoice. That is the check that
  stops a substituted invoice.
- **Receipt** adds `paid` (amount), `fee`, and `preimage` once the mint shows one.
  - `state: "submitted"` while the mint holds the payment pending.
  - `indeterminate` when the wallet can't tell whether the mint started the payment.
  - The wallet writes every mint call down before sending it (INVARIANTS), so it meets the failure
    rule: `failed` means no melt was sent and none will be.
- **Disclosure:**
  - the mint learns the invoice: payee node, amount, payment hash and timing (`amount`, `payee`,
    `timing` to `mint`);
  - Lightning routing nodes see the amount and the hash (`amount`, `transaction` to `lightning`);
  - the payee learns that the invoice was paid by the mint's node, not by whom;
  - the wallet's network address goes to the mint unless the mint is reached through Tor, which is
    then the infrastructure row's name.

### `cashu.tokens.send`

The wallet gives the **requester** a token worth an amount: value leaves the person's wallet into
the app's hands.

```cddl
cashu-send = { schema: "cashu.send.v1", ? mint: tstr, unit: tstr, amount: tstr, ? memo: tstr .size (0..200) }
```

- The prompt MUST say that the app receives a bearer token: whoever holds it can spend it.
- **Provider-filled:** which coins; a swap for exact change when needed, within a fee the prompt
  shows.
- **Receipt** adds `token`, `amount`, `mint`, `fee`.
  - `state: "done"`: from here the value is the requester's.
  - If a swap was sent and its answer lost: `indeterminate`. The wallet recovers its own outputs
    (NUT-09) and keeps the coins.
- **Disclosure:**
  - when a swap is needed: `amount` and `timing` to `mint`;
  - with no swap (coins of the exact amount are at hand), no observer outside the request;
  - whoever later holds the token learns the mint, the amount and the coins' keysets.

### `cashu.tokens.receive`

The wallet takes in a token the requester has, for example change or a payment the app received
for the person.

```cddl
cashu-receive = { schema: "cashu.receive.v1", token: tstr }
```

- The prompt shows the amount and the mint. A mint the wallet doesn't use yet is a separate
  decision (trust in a new mint), shown as such. A wallet MAY refuse unknown mints.
- **Provider-filled:** the swap (NUT-03) into fresh coins.
- **Receipt** adds `amount` (after fees) and `fee`.
  - `failed` if the token was already spent.
  - Same `indeterminate` rule as above.
- **Disclosure:** `amount` and `timing` to `mint`, at redemption.
- **Note:** the token travels in the request parameters, so the host routing sees a bearer secret.
  The envelope has no notion of a secret parameter (see question 3).

### `cashu.invoices.request`

The person gives a Lightning invoice at which the requester, or whoever it passes it to, can pay
into their wallet (NUT-04 mint quote). It is the Cashu equivalent of `lez.addresses.share`.

```cddl
cashu-invoice = { schema: "cashu.invoice.v1", ? mint: tstr, unit: tstr, amount: tstr }
```

- **Receipt** adds `invoice`, `expiry` and `state: "accepted"` with a `job`. The wallet mints the
  coins once the invoice is paid, without asking again.
- **Disclosure:**
  - `amount` and `timing` to `mint`;
  - whoever pays learns the mint's Lightning node (`counterparty`).

## Standing allowances (outside the envelope)

The grant flow stays as it is: app-to-wallet module calls under an allowance the person approved.
An app requests one with `request_grant` today, and the person approves it in the wallet's Apps
tab. A host-level way to raise that request, and to see and revoke allowances, belongs to the
host's grants work (logos-basecamp #598, #667), not to this profile.

## Where the envelope fits e-cash, and where it doesn't

Feedback for logos-lips#601, from writing this profile:

1. **It fits.** The effect, `expect`, `exact`, the receipt states and the failure rule map onto
   Cashu without strain. The wallet's existing rule, "every mint call is written down before it is
   sent", is what lets it meet the failure rule. `expect.materialization` (the payment hash) is
   exactly the check a paying app needs.
2. **Observers.** Every Cashu action has the mint as an observer, and Lightning payments have
   routing nodes. `service` with a name works, but `mint` and `lightning` as listed observers
   would let profiles of different e-cash and Lightning wallets compare. Profile rule 7 asks for
   exactly this kind of extension.
3. **Secret parameters.** `cashu.tokens.receive` carries a bearer secret in its parameters, and
   `cashu.tokens.send` returns one in its receipt. The envelope should say how such values are
   marked, so that hosts and providers never log them and never include them in `refs` or receipts
   shown to anyone else. A group can share an effect's digest safely, but a group that passes the effect around to
   agree on it passes the token, and with it the value.
4. **Standing approvals are the common case for machine payments.** A connector paying per API
   call can't raise an intent each time: under 0.4.2 a module's request opens only after the
   person's click. The spec rightly leaves standing approvals out, but it should point at where
   they are specified, or a provider will keep inventing its own (as `request_grant` does). The
   host-grants direction in logos-basecamp #598 / #667 is one candidate.
5. **Not a chain family.** E-cash is a provider class, like storage. The `cashu.*` first segment
   fits the profile naming rule, but the Appendix B table should list it.

## Open questions

1. **Unit and mint names.** Should mints get a stable identifier beyond the URL (the mint's public
   key from NUT-06 info)? A mint can move.
2. **Locked tokens.** NUT-11 (P2PK) would let `cashu.tokens.send` lock a token to a counterparty's
   key, so that holding it doesn't mean owning it. The wallet doesn't support it yet.
3. **Secret parameters.** See the feedback above.
