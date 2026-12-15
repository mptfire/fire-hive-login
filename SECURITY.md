# Security Policy

Fire Hive Login is a browser signing extension that holds Hive private keys. This
document describes what is supported, how to report vulnerabilities, and where the
trust boundaries are. It is written to be checked against the architecture, not
marketing.

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.3.x | ✅ Supported |
| < 0.3.0 | ❌ Unsupported — upgrade before reporting |

## Reporting a Vulnerability

**Primary channel: GitHub Private Vulnerability Reporting.**
Open [Security → Report a vulnerability](https://github.com/mptfire/fire-hive-login/security/advisories/new)
(a structured form is preloaded from `.github/VULNERABILITY_REPORT.yml`).

- **Do NOT open public GitHub issues, pull requests, or Hive/Nostr posts for
  unpatched vulnerabilities.** Public disclosure of an unpatched bug puts other
  users' keys at risk.
- Acknowledgment: within **72 hours** of report receipt.
- Triage / fix plan: within **7 days**.
- Disclosure: coordinated with the reporter upon patch release.
- This is a volunteer/hobbyist project — there is **no monetary bug bounty**.
  Reporter credit is offered in the published advisory unless anonymity is requested.

## Security Architecture & Trust Boundary (summary)

- **Key storage:** private keys are encrypted in extension-origin IndexedDB, wrapped by
  a non-extractable Web Crypto AES-GCM-256 key (`extractable: false`). Keys never leave
  the MV3 service worker; no page, content script, or extension UI page can read them.
- **Hostile input surface:** content scripts and page `CustomEvent` payloads are treated
  as hostile. All policy, authority, signer, and origin checks are enforced inside the
  service worker (`src/background/sw.mjs`, `src/lib/policy.mjs`) — never trusted from the
  page side of the bridge.
- **Key scope:** posting and active keys only. Owner and memo keys are refused at import
  (verified against on-chain account authorities and Base58Check checksums).
- **Hard blocks:** authority-changing and recovery operations
  (`account_update`/`account_update2` with authority fields, `change_recovery_account`,
  `request_account_recovery`, `recover_account`, `reset_account`, `set_reset_account`,
  `create_claimed_account`, `decline_voting_rights`) are never signed.
- **Silent signing:** reversible posting operations sign silently only for explicitly
  connected HTTPS origins (per-origin opt-in, revocable). Funds-out and active-authority
  operations prompt every time. See `README.md` ("Policy & Key Model") for the exact table.

## In Scope

- Key extraction from the vault or across the extension/page boundary.
- Silent-signing bypass of active-key / funds-out confirmation prompts.
- Posting-only invariant bypass in `requestBroadcast` (e.g. an active-authority
  operation signed with the posting key path).
- Origin/sender spoofing across the `CustomEvent` / `postMessage` /
  `chrome.runtime.sendMessage` chain.
- Confirmation-window clickjacking, token replay, or TOCTOU between approval and signing.
- XSS / injection in extension pages (`public/popup.html`, `public/confirm.html`,
  `public/import.html`).

## Out of Scope

- A compromised operating system or browser profile with root/filesystem access.
- A user-approved site performing operations that are allowed silent posting operations
  after the user clicked "Allow site" (revoke in the popup instead).
- Third-party Hive RPC node downtime or misbehavior (failover list is public in
  `src/lib/sign.mjs`).
- Social engineering of the user into approving a prompt.
