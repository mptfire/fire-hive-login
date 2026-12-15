# Changelog

All notable changes to Fire Hive Login are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: semver.
Tag dates and commits below are taken verbatim from git — see
`git for-each-ref refs/tags` in the repository.

## [0.3.0] — 2026-12-15 (tag `v0.3.0`, commit `5dfc322`)

### Added
- **Scoped `requestBroadcast`:** the generic Keychain broadcast method is now accepted
  with a hard, worker-enforced invariant — **every operation in the array must require
  posting authority**. Multi-operation bundles (e.g. PeakD's `comment` +
  `comment_options` post transaction) are signed and broadcast as one transaction.
  Active-authority ops are refused with `ROLE_MISMATCH` (use the dedicated per-op
  methods), authority changes stay hard-blocked, every signer field must match the
  vaulted account, 20-operation cap.
- 9 new full-stack acceptance probe checks covering broadcast bundles, refusals, and
  Connect-site approve/deny paths (65/65 total).
- `SECURITY.md`, structured Private Vulnerability Reporting form, issue templates,
  CI workflow, deterministic `npm run pack` release zips with `SHA256SUMS.txt`,
  repository screenshots (dummy-fixture accounts only).

### Changed
- `npm run verify` now builds **before** running tests (the acceptance probe tests the
  built `dist/` artifacts, so a stale build could produce misleading results).
- Multi-operation confirmation windows now read "Broadcast transaction (N operations)"
  for broadcast bundles ("Sign transaction" remains for sign-only `requestSignTx`).
- MIT LICENSE normalised to the standard machine-detectable text (attribution moved to
  `NOTICE.md`).

## [0.2.2] — 2026-12-04 (tag `v0.2.2`, commit `c74c233`)

### Changed
- Dropped invalid Chromium `windows` permission for Chrome Web Store compliance.

## [0.2.1] — 2026-12-04 (tag `v0.2.1`, commit `5b5d2fa`)

### Changed
- Display clean version number in the popup and import UI.

## [0.2.0] — 2026-12-04 (tag `v0.2.0`, commit `6507d32`)

### Added
- Public release preparation: neutral placeholder naming, AMO minimum versions,
  repository metadata.

---

Earlier development (v0.1.x) predates tagging in this repository's mirror history and
is not listed here.
