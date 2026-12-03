// Senior-review acceptance probe for Fire Hive Login v0.1.5.
// Mirrors /tmp/fire-hive-proposal.n8vqgjun/probe.cjs (review) + the acceptance table in
// fire-hive-login-v0.1.5-task-packet.md. Dummy data only. No network, no real keys.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const { randomBytes, createHash } = require('node:crypto');
const req = createRequire(path.join(process.cwd(), 'package.json'));
const { IDBFactory } = req('fake-indexeddb');
const hive = req('hive-tx');
const ecc = req('@hiveio/hive-js/lib/auth/ecc');
const shipped = path.join(process.cwd(), 'dist/chromium');
const file = rel => fs.readFileSync(path.join(shipped, rel), 'utf8');
const current = file('background/sw.js');

let fails = 0;
const check = (label, ok, detail = '') => { if (!ok) fails++; console.log((ok ? 'PASS' : 'FAIL'), label, detail ? '— ' + detail : ''); };

const fixture = { name: 'review-fixture' };
const fixtureInput = { username: fixture.name };
for (const role of ['posting', 'active']) {
  const k = hive.PrivateKey.fromSeed(randomBytes(32).toString('hex'));
  fixture[role] = { weight_threshold: 1, key_auths: [[k.createPublic('STM').toString(), 1]], account_auths: [] };
  fixtureInput[role] = k.toString();
}
fixture.owner = { weight_threshold: 1, key_auths: [['STM1111111111111111111111111111111111114T1Anm', 1]], account_auths: [] };
fixture.memo_key = 'STM1111111111111111111111111111111111114T1Anm';

const runtimeId = 'local-fixture';
const base = 'chrome-extension://' + runtimeId + '/';
const internal = { id: runtimeId, url: base + 'public/import.html', tab: { id: 5, url: base + 'public/import.html', windowId: 3 } };
const relay = { id: runtimeId, url: 'https://example.test/', tab: { id: 7, url: 'https://example.test/', windowId: 4 } };
const outsider = { id: 'other-extension', url: 'https://evil.test/', tab: { id: 9, url: 'https://evil.test/', windowId: 6 } };

function boot(code, indexedDB, legacy) {
  let handler;
  const db = { fhl_wrap_v1: {}, fhl_vault_v1: { iv: [0], ct: [0] } };
  const runtime = { id: runtimeId, getURL: p => base + p, onMessage: { addListener: fn => { handler = fn; } } };
  // chrome.windows stub: "create" a confirm window then immediately close it (user denied).
  const windows = {
    create: (_opts, cb) => { cb && cb({ id: 101 }); setTimeout(() => windows.onRemoved.listeners.slice().forEach(f => f(101)), 0); },
    onRemoved: { listeners: [], addListener(f) { this.listeners.push(f); }, removeListener(f) { this.listeners = this.listeners.filter(x => x !== f); } },
    remove: () => {},
  };
  const local = {
    get: async k => Object.fromEntries([].concat(k).filter(n => legacy && n in db).map(n => [n, db[n]])),
    set: async o => Object.assign(db, JSON.parse(JSON.stringify(o))),
    remove: async k => { for (const n of [].concat(k)) delete db[n]; },
  };
  const context = vm.createContext({
    chrome: { runtime, windows, storage: { local } }, crypto, CryptoKey, indexedDB, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
    AbortSignal, URL, setTimeout, clearTimeout, console,
    fetch: async (_url, options) => {
      const request = JSON.parse(options.body);
      if (request.method !== 'condenser_api.get_accounts') throw Error('unexpected RPC ' + request.method);
      // Faithful stub: only the fixture username resolves; anything else = account not found (like the real chain).
      if (JSON.stringify(request.params[0]) !== JSON.stringify([fixture.name])) {
        return { ok: true, json: async () => ({ result: [] }) };
      }
      return { ok: true, json: async () => ({ result: [fixture] }) };
    },
  });
  context.importScripts = url => vm.runInContext(file(url.slice(base.length)), context);
  vm.runInContext(code, context);
  return (msg, sender = internal) => new Promise(resolve => handler(msg, sender, resolve));
}

async function main() {
  const db = new IDBFactory();
  let W = boot(current, db, true);

  // ---- status carries public metadata + build identity (acceptance row: compatible) ----
  const st = await W({ type: 'FHL_STATUS' });
  check('STATUS returns buildId + protocol', typeof st.buildId === 'string' && st.buildId.startsWith('0.1.5+') && st.protocol === '2', `${st.buildId}/${st.protocol}`);
  check('STATUS legacy distinguishes marker vs ciphertext', st.legacy && st.legacy.ciphertext === true, JSON.stringify(st.legacy));

  // ---- legacy import name rejected BEFORE anything (acceptance row: old page + new worker) ----
  const legacyImport = await W({ type: 'FHL_IMPORT', ...fixtureInput });
  check('legacy FHL_IMPORT rejected (PROTOCOL_MISMATCH)', legacyImport.success === false && legacyImport.error === 'PROTOCOL_MISMATCH');

  // ---- protocol mismatch rejected ----
  const badProto = await W({ type: 'FHL_IMPORT_V2', protocol: '1', ...fixtureInput });
  check('FHL_IMPORT_V2 with wrong protocol rejected', badProto.success === false && badProto.error === 'PROTOCOL_MISMATCH');

  // ---- management ops blocked from the content-script relay (acceptance row) ----
  const mgmtFromRelay = await W({ type: 'FHL_IMPORT_V2', protocol: '2', ...fixtureInput }, relay);
  check('IMPORT from relay context rejected', mgmtFromRelay.success === false && mgmtFromRelay.error === 'SENDER_REJECTED');
  const resetFromRelay = await W({ type: 'FHL_RESET_VAULT' }, relay);
  check('RESET from relay context rejected', resetFromRelay.success === false);
  const outsiderStatus = await W({ type: 'FHL_STATUS' }, outsider);
  check('other-extension sender rejected', outsiderStatus.success === false && outsiderStatus.error === 'SENDER_REJECTED');

  // ---- valid import (on-chain verification via stubbed public account data) ----
  const ok = await W({ type: 'FHL_IMPORT_V2', protocol: '2', ...fixtureInput });
  check('IMPORT_V2 valid pair succeeds', ok.success === true && ok.activeSaved === true, ok.message || '');
  check('import response has no key material', !JSON.stringify(ok).includes(fixtureInput.posting.slice(0, 8)));

  // ---- owner / memo / wrong-role refused, previous vault preserved ----
  const before = await W({ type: 'FHL_STATUS' });
  const ownerWif = hive.PrivateKey.fromSeed('owner-fixture').toString();
  fixture.owner = { weight_threshold: 1, key_auths: [[hive.PrivateKey.fromString(ownerWif).createPublic('STM').toString(), 1]], account_auths: [] };
  const asOwner = await W({ type: 'FHL_IMPORT_V2', protocol: '2', username: fixture.name, posting: ownerWif });
  check('owner key refused as posting', asOwner.success === false && asOwner.error === 'KEY_ROLE_REFUSED', asOwner.message || '');
  const swapped = await W({ type: 'FHL_IMPORT_V2', protocol: '2', username: fixture.name, posting: fixtureInput.active });
  check('active key in posting slot refused (role mismatch)', swapped.success === false && swapped.error === 'ROLE_MISMATCH', swapped.message || '');
  const wrongAcct = await W({ type: 'FHL_IMPORT_V2', protocol: '2', username: 'someone-else', posting: fixtureInput.posting });
  check('key for different account refused', wrongAcct.success === false, wrongAcct.error);
  const after = await W({ type: 'FHL_STATUS' });
  check('previous readable vault preserved after failed replacements', after.state === 'ready' && after.username === fixture.name);

  // ---- worker restart: vault reads back both roles (acceptance row) ----
  W = boot(current, db, true);
  const fresh = await W({ type: 'FHL_STATUS' });
  check('fresh worker STATUS ready with username + roles', fresh.state === 'ready' && fresh.username === fixture.name && fresh.hasPosting === true && fresh.hasActive === true);

  // ---- login: content-script relay reaches signing; signature verifies (acceptance row) ----
  const login = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'posting', message: 'test login' }, relay);
  check('relay signBuffer reaches signing (posting, silent)', login.success === true, login.message || '');
  const publicKey = ecc.PrivateKey.fromWif(fixtureInput.posting).toPublicKey();
  const bytes = Buffer.from('test login');
  const verifies = ecc.Signature.fromHex(login.signature).verifyBuffer(bytes, publicKey);
  check('SIGNATURE VERIFIES with independent hive-js verifier', verifies === true);
  check('response carries derived publicKey', login.publicKey === fixture.posting.key_auths[0][0]);

  // serialized-Buffer challenge form decodes + verifies
  const bufChallenge = JSON.stringify({ type: 'Buffer', data: Array.from(Buffer.from('binary \u00e9 challenge')) });
  const login2 = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'posting', message: bufChallenge }, relay);
  const bytes2 = Buffer.from('binary \u00e9 challenge');
  check('serialized-Buffer challenge decodes + verifies', login2.success === true && ecc.Signature.fromHex(login2.signature).verifyBuffer(bytes2, publicKey) === true);

  // active challenge requires approval (no confirm window in this harness → denied, not signed)
  const activeLogin = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'active', message: 'x' }, relay);
  check('ACTIVE challenge requires approval (not silently signed)', activeLogin.success === false && activeLogin.error === 'USER_DENIED', activeLogin.message || '');

  // role/account guards
  const badRole = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'memo', message: 'x' }, relay);
  check('memo role rejected', badRole.success === false && badRole.error === 'BAD_ROLE');
  const wrongUser = await W({ type: 'FHL_SIGN_BUFFER', username: 'not-me', authority: 'posting', message: 'x' }, relay);
  check('account mismatch rejected', wrongUser.success === false && wrongUser.error === 'ACCOUNT_MISMATCH');

  // ---- management ops from extension page still work ----
  const reset = await W({ type: 'FHL_RESET_VAULT' });
  check('RESET from extension page works + wipes legacy', reset.success === true);
  const cleared = await W({ type: 'FHL_STATUS' });
  check('after reset: empty, no legacy', cleared.state === 'empty' && cleared.legacy.ciphertext === false);

  console.log(fails === 0 ? '\nALL ACCEPTANCE CHECKS PASS' : `\n${fails} FAILURES`);
  // The confirm-TTL timer keeps the event loop alive; exit explicitly.
  process.exit(fails ? 1 : 0);
}
main().catch(e => { console.error('PROBE ERROR', e.name, e.message); process.exitCode = 1; });
