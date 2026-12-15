# Fire Hive Login

A lightweight, device-bound Hive blockchain signing extension built for Chromium/Brave and Firefox.

Created by **@mypathtofire** · MIT License.

## Policy & Key Model

- **Key scope:** Posting and active keys only. Owner and memo keys are refused on import (checked against on-chain account authorities and Base58Check checksums).
- **Connected sites (per-origin opt-in):** The first time an HTTPS site requests a silent operation, Fire Hive Login asks once to **Connect site** (`Allow site`). Approved origins are stored locally in `chrome.storage.local` (`fhl_allowed_origins_v1`) and can be removed individually from the extension popup (or wiped on **Revoke**).
- **Silent signing (for connected sites):** Reversible posting operations (`signBuffer` with posting key, `vote`, `comment`, `comment_options`, `delete_comment`, `claim_reward_balance`, posting-authority `custom_json`, metadata-only `account_update2`, posting `signTx`, posting-only `requestBroadcast` bundles) and verified single-action self-only Hive-Engine `tokens.stake` (`to === your account`).
- **One-click confirmation (always, even on connected sites):** Transfers, savings deposits/withdrawals, power-ups/downs, delegations, market orders, witness/proposal governance, active `signBuffer`, active `custom_json` (including buys/sells/token transfers), multi-operation active `signTx`, and any unrecognized operation.
- **Hard-blocked:** Authority-changing and recovery operations (`account_update`/`account_update2` with authority/memo fields, `change_recovery_account`, `request_account_recovery`, `recover_account`, `reset_account`, `set_reset_account`, `create_claimed_account`, `decline_voting_rights`).
- **Log out / Pause:** Temporarily pauses all signing without wiping your encrypted local vault or connected sites; **Revoke** wipes all keys and connected sites from the browser.

## Supported `window.hive_keychain` Methods

`requestHandshake`, `requestSignBuffer`, `requestSignTx`, `requestCustomJson`, `requestTransfer`, `requestVote`, `requestPost`, `requestBroadcast` (scoped, see below), `requestDelegation`, `requestProxy`, `requestWitnessVote`, `requestSavingsOperation`.

**`requestBroadcast` is posting-key-only (v0.3.0):** every operation in the array must require posting authority (`comment`, `comment_options`, `vote`, `delete_comment`, `claim_reward_balance`, posting-authority `custom_json`, metadata-only `account_update2`). Operations that need the active key (transfers, staking, governance) are refused with `ROLE_MISMATCH` — use the dedicated per-op methods instead. Multi-operation bundles (e.g. PeakD's `comment` + `comment_options` post transaction) are signed and broadcast as one transaction; authority changes stay hard-blocked; every signer field must match the vaulted account; the 20-operation cap keeps confirmation windows readable.

Unsupported methods (`encode`, `decode`, `swap`, `convert`, encrypted `#` memos, `comment_options` via `requestPost`) return explicit errors rather than failing silently.

## Security & Privacy Notes

- Private keys are stored locally in extension-origin IndexedDB wrapped by a non-extractable Web Crypto AES-GCM-256 key (`extractable: false`).
- Connected HTTPS origins are stored locally in `chrome.storage.local` (`fhl_allowed_origins_v1`) and never leave your browser.
- See [PRIVACY.md](./PRIVACY.md) for data-handling details.

## Reproducible Build

Requires Node.js >= 20 and npm:

```bash
npm ci
npm run build
```

Outputs are written to `dist/chromium/` and `dist/firefox/`.
Run the test suite:

```bash
npm test
npm run test:acceptance
```
