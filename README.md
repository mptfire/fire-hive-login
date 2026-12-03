# Fire Hive Login

A lightweight, device-bound Hive blockchain signing extension built for Chromium/Brave and Firefox.

Created by **@mypathtofire** · MIT License.

## Policy & Key Model

- **Key scope:** Posting and active keys only. Owner and memo keys are refused on import (checked against on-chain account authorities and Base58Check checksums).
- **Silent signing:** Reversible posting operations (`signBuffer` with posting key, `vote`, `comment`, `comment_options`, `delete_comment`, `claim_reward_balance`, posting-authority `custom_json`, metadata-only `account_update2`) and verified single-action self-only Hive-Engine `tokens.stake` (`to === your account`).
- **One-click confirmation:** Transfers, savings deposits/withdrawals, power-ups/downs, delegations, market orders, witness/proposal governance, active `signBuffer`, active `custom_json` (including buys/sells/token transfers), multi-operation active `signTx`, and any unrecognized operation.
- **Hard-blocked:** Authority-changing and recovery operations (`account_update`/`account_update2` with authority/memo fields, `change_recovery_account`, `request_account_recovery`, `recover_account`, `reset_account`, `set_reset_account`, `create_claimed_account`, `decline_voting_rights`).
- **Log out / Pause:** Temporarily pauses all signing without wiping your encrypted local vault; **Revoke** wipes all keys from the browser.

## Supported `window.hive_keychain` Methods

`requestHandshake`, `requestSignBuffer`, `requestSignTx`, `requestCustomJson`, `requestTransfer`, `requestVote`, `requestPost`, `requestDelegation`, `requestProxy`, `requestWitnessVote`, `requestSavingsOperation`.

Unsupported methods (`encode`, `decode`, `swap`, `broadcast`, `convert`, encrypted `#` memos, `comment_options`) return explicit errors rather than failing silently.

## Security & Privacy Notes

- Private keys are stored locally in extension-origin IndexedDB wrapped by a non-extractable Web Crypto AES-GCM-256 key (`extractable: false`).
- All HTTPS origins (`https://*/*`) receive the `window.hive_keychain` bridge so Hive dApps work without per-site allowlist friction; reversible posting requests sign silently while value-moving or active requests always open a confirmation window.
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
