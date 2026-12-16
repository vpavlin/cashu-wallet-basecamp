# Cashu Wallet for Logos Basecamp

A [Cashu](https://cashu.space) e-cash wallet for Logos Basecamp. It holds coins from any Cashu
mint, reaches the mints through Tor, and lets other apps spend only what you allowed them.

- **`cashu_wallet_module`** (core module) holds the coins, talks to the mints, and keeps the grants.
- **`cashu_wallet_ui`** (app) shows your balance per mint and lets you top up over Lightning,
  send and receive tokens (with QR codes), pay invoices, move sats between mints, manage mints,
  decide which apps may spend, and back up or restore the wallet.

Status: **module 0.2.11, app 0.4.12**, published in vpavlin's Logos Modules catalog for Linux
x86_64, Linux arm64 and macOS (Apple Silicon). Both need `tor_module` from Logos Official.

## Use it

1. Install **Cashu Wallet** in Basecamp.
2. **Back up the wallet**: in the **Backup** tab, write down the 12-word recovery phrase and confirm it.
   The phrase, together with the list of mints you used, restores your coins on another computer.
3. **Top up**: **Receive** → *Top up with Lightning*. Pick a mint (add mints by URL in the **Mints**
   tab), enter an amount and pay the Lightning invoice. The coins arrive once the mint sees the payment.
4. **Send** / **Receive**: make a token for an exact amount, or paste or scan one to take it in.
5. **Apps**: when an app such as [Routstr](https://github.com/vpavlin/routstr-basecamp) asks to
   spend, pick a mint and allow it. You can revoke any grant at any time.

## Apps spend through grants

An app asks for a **grant**: up to a limit, in a unit, at one mint, per day, week, month or in
total, with its reason shown to you. Once you approve it, the app can:

- `spend(grant, amount)`: get a token worth at least `amount`, within what is left;
- `settle(token, change)`: hand back its change;
- `reclaim(token)`: take back a token it never used.

An app sees only its own grants and how much is left of them. It never sees your balance, your
other mints or your history. The full API, with who may call each method, is documented in
`cashu_wallet_module/rust-lib/src/glue.rs`.

## Safety

- **Nothing is lost when an answer is.** Every call to a mint is written to disk before it is
  sent, and on restart the wallet finds out what happened (NUT-07 states, NUT-09 restore).
- **Deterministic secrets (NUT-13)** come from the recovery phrase, and a counter is never used
  twice. That's what makes restoring possible.
- **Only capable mints.** A mint must support NUT-07, NUT-09 and NUT-12 to be added.
- **Tor by default.** Each mint is reached over Tor unless you switch that mint to direct.

[docs/INVARIANTS.md](docs/INVARIANTS.md) lists every guarantee, the faults it holds under, and the
code and tests that enforce it. The design was audited in several rounds; the findings and fixes
are marked in the code. The research behind it is in
[docs/research/cashu-wallets-2026-12.md](docs/research/cashu-wallets-2026-12.md).

**Known limitation:** the wallet file (`module_data/cashu_wallet_module/…/wallet.json`, with the
phrase and the coins) is readable by your user account only (mode 0600). It is **not
encrypted yet**. Treat it like cash, and keep amounts small.

## Build and test

Nix with flakes. The builder is logos-module-builder 0.4.0 (Basecamp 0.4.x).

```sh
cd cashu_wallet_module && nix build .#lgx-portable
cd ../cashu_wallet_ui && nix build .#lgx-portable
cd ../cashu_wallet_module/rust-lib
cargo test --no-default-features --lib     # unit, regression and fuzz tests against fake mints
```

The `tests/*_live.rs` tests need a real mint and are not run by default. CI builds the arm64 and
macOS packages from tags (`arm64-<version>`, `darwin-<version>`).

## License

Dual-licensed under either **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0**
([LICENSE-APACHE](LICENSE-APACHE)) at your option, matching the Logos / Basecamp ecosystem.
