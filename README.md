# Fire Hive Login

A lightweight, device-bound Hive blockchain signing extension for Chromium/Brave and
Firefox. Speaks the `window.hive_keychain` protocol with zero telemetry, zero trackers,
and keys that never leave your device — plus a deliberately scoped security model that
refuses owner/memo keys and hard-blocks authority changes.

Created by **@mypathtofire** · MIT License.

[Install](#installation) · [Policy & Security Model](#policy--key-model) · [Supported Methods](#supported-windowhive_keychain-methods) · [Screenshots](#screenshots) · [Tested dApps](#tested-dapps) · [Reproducible Build](#reproducible-build) · [Security Policy](./SECURITY.md) · [Privacy](./PRIVACY.md) · [Changelog](./CHANGELOG.md)

## Screenshots

| | |
| --- | --- |
| ![Popup — ready state with connected sites](docs/screenshots/popup-ready.png) | ![Manage Keys import with owner/memo refusal](docs/screenshots/import-keys.png) |
| ![Connect Site prompt](docs/screenshots/confirm-connect.png) | ![Transfer confirmation window](docs/screenshots/confirm-transfer.png) |

Dummy-fixture captures (`@demo-user`, `https://example.test`) — no real accounts.

## Installation

### Chromium / Brave (unpacked)

1. Download and unzip a release (or run `npm run build` from source).
2. Open `chrome://extensions`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the `dist/chromium/` directory.

### Firefox (temporary add-on)

1. Run `npm run build` (or unzip the Firefox build).
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on…** and select `dist/firefox/manifest.json`.
   (Temporary add-ons are removed on restart until an AMO-signed release is used.)

### Verify build integrity

Release zips ship with a checksum manifest produced by the same deterministic packer
you can run locally:

```bash
sha256sum -c SHA256SUMS.txt   # inside the unzipped release folder, or against npm run pack output
```

## Policy & Key Model

- **Key scope:** Posting and active keys only. Owner and memo keys are refused on import
  (checked against on-chain account authorities and Base58Check checksums).
- **Connected sites (per-origin opt-in):** The first time an HTTPS site requests a silent
  operation, Fire Hive Login asks once to **Connect site** (`Allow site`). Approved origins
  are stored locally in `chrome.storage.local` (`fhl_allowed_origins_v1`) and can be removed
  individually from the extension popup (or wiped on **Revoke**).
- **Silent signing (for connected sites):** Posting-authority operations — `signBuffer`
  with the posting key, `vote`, `comment`, `delete_comment`, `claim_reward_balance`,
  posting-authority `custom_json`, metadata-only `account_update2`, posting `signTx`, and
  posting-only `requestBroadcast` bundles — plus verified single-action self-only
  Hive-Engine `tokens.stake` (`to === your account`). Note that `comment_options` (which
  sets payout and beneficiary rules on a post) is a posting-authority operation accepted
  only inside `requestBroadcast` bundles; it signs silently for connected sites under the
  same policy, never across origins.
- **One-click confirmation (always, even on connected sites):** Transfers, savings
  deposits/withdrawals, power-ups/downs, delegations, market orders, witness/proposal
  governance, active `signBuffer`, active `custom_json` (including buys/sells/token
  transfers), multi-operation active `signTx`, and any unrecognized operation.
- **Hard-blocked:** Authority-changing and recovery operations (`account_update`/
  `account_update2` with authority/memo fields, `change_recovery_account`,
  `request_account_recovery`, `recover_account`, `reset_account`, `set_reset_account`,
  `create_claimed_account`, `decline_voting_rights`).
- **Log out / Pause:** Temporarily pauses all signing without wiping your encrypted local
  vault or connected sites; **Revoke** wipes all keys and connected sites from the browser.

## Supported `window.hive_keychain` Methods

| Method | Authority | Connected-site behavior | Notes |
| --- | --- | --- | --- |
| `requestHandshake` | — | always allowed | Provider-detection callback. |
| `requestSignBuffer` | Posting or Active | posting: silent once connected; active: confirm every time | Login challenges. Response carries signature + derived public key. |
| `requestSignTx` | Posting or Active | posting ops: silent once connected; active ops / multi-op: always prompt | Signs and returns the transaction — **never broadcasts**; the app broadcasts. |
| `requestCustomJson` | Posting or Active | posting: silent once connected; active: always prompt (except verified self-only `tokens.stake`) | Follows, reblogs, game actions. |
| `requestTransfer` | Active | always confirm | Amount normalized to 3 decimals; `#` encrypted memos refused. |
| `requestVote` | Posting | silent once connected | Weight −10000…10000. |
| `requestPost` | Posting | silent once connected | Plain `comment` op; `comment_options` refused (use `requestBroadcast` bundles). |
| `requestBroadcast` | Posting only (worker-enforced) | posting ops: silent once connected; any active-auth op → `ROLE_MISMATCH` | ≤ 20 ops, one signed transaction. PeakD-style `comment` + `comment_options` bundles. |
| `requestDelegation` | Active | always confirm | HP amounts auto-converted to VESTS. |
| `requestProxy` | Active (per policy) | always confirm | Set or clear the account proxy. |
| `requestWitnessVote` | Active (per policy) | always confirm | Approve / unvote a witness. |
| `requestSavingsOperation` | Active | always confirm | Deposit / withdraw; `#` memos refused. |

**Explicitly refused** (clear error, never silent failure): `encode`, `decode`, `swap`,
`convert`; encrypted `#` memos; authority-changing and recovery operations;
`comment_options` via `requestPost`; owner and memo keys at import.

## Tested dApps

| dApp | What works |
| --- | --- |
| PeakD | Login, votes, posting (bundled `comment` + `comment_options` via scoped `requestBroadcast`). |
| Splinterlands | Login challenges (`signBuffer`), battle settlement (`signTx`, posting `custom_json`). |
| Hivequs | Login, comments, votes (drop-in provider; broadcast fallback chain verified). |

## Mirrors & Verification

- **GitHub:** `github.com/mptfire/fire-hive-login` (public, MIT).
- **Nostr / ngit (NIP-34 + GRASP):**
  `nostr://npub1zsyt45zfh2u28zuhvp66lljp8s6jrwlw7ckvfn34255e7jt37t9qx0xwsm/relay.ngit.dev/fire-hive-login`
  (also indexed at `gitnostr.com`).
- Tags and commits are identical across mirrors; verify with `git ls-remote` on either.

## Reproducible Build

Requires Node.js >= 20 and npm:

```bash
npm ci
npm run build          # dist/chromium/ + dist/firefox/
npm test               # unit tests
npm run test:acceptance  # full-stack probe against the built dist/ (build first!)
npm run verify         # build -> unit tests -> acceptance probe, in one command
npm run pack           # release/*.zip + SHA256SUMS.txt (deterministic, sorted entries)
(cd release && sha256sum -c SHA256SUMS.txt)
```

Outputs are written to `dist/chromium/` and `dist/firefox/`; release zips and checksums
to `release/`.
