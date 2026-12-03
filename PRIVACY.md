# Privacy Policy — Fire Hive Login

**Data collection:** None. Fire Hive Login collects zero telemetry, zero analytics, zero crash reports, and zero usage tracking.

**Local storage:**
- Imported posting and active WIFs are stored solely on your device in extension-origin IndexedDB, encrypted with a non-extractable Web Crypto AES-GCM-256 key. Private keys never leave the extension background context and are never transmitted to any server.
- Connected site origins (approved via the one-click Connect site prompt) are stored locally on your device in `chrome.storage.local` (`fhl_allowed_origins_v1`), can be removed individually in the extension popup, and are wiped on Revoke.

**Network requests:** The extension communicates only with public Hive blockchain JSON-RPC nodes (`https://api.hive.blog`, `https://api.deathwing.me`, `https://api.hive-api.arcange.eu`) to:
1. Verify imported public keys against your public on-chain account authorities (`condenser_api.get_accounts`).
2. Fetch dynamic global properties (`condenser_api.get_dynamic_global_properties`) when building or converting transactions.
3. Broadcast signed transactions (`condenser_api.broadcast_transaction`) initiated by your dApp interactions.

No data is sent to the extension author (`@mypathtofire`) or any third-party analytics service.
