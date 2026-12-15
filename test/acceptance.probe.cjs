// Senior-review acceptance probe for Fire Hive Login v0.1.6.
// Tests both direct worker messages and full-stack page -> hive_keychain.js -> content-script.js -> sw.js -> confirm.
// Dummy data only. No network, no real keys.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const { randomBytes } = require('node:crypto');
const req = createRequire(path.join(process.cwd(), 'package.json'));
const { IDBFactory } = req('fake-indexeddb');
const hive = req('hive-tx');
const ecc = req('@hiveio/hive-js/lib/auth/ecc');
const shipped = path.join(process.cwd(), 'dist/chromium');
const file = rel => fs.readFileSync(path.join(shipped, rel), 'utf8');
const current = file('background/sw.js');

let fails = 0;
const check = (label, ok, detail = '') => {
  if (!ok) fails++;
  console.log((ok ? 'PASS' : 'FAIL'), label, detail ? '— ' + detail : '');
};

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
const confirmSender = (winId = 101) => ({ id: runtimeId, url: base + 'public/confirm.html', tab: { id: 88, url: base + 'public/confirm.html', windowId: winId } });
const relay = { id: runtimeId, url: 'https://example.test/', tab: { id: 7, url: 'https://example.test/', windowId: 4 } };
const outsider = { id: 'other-extension', url: 'https://evil.test/', tab: { id: 9, url: 'https://evil.test/', windowId: 6 } };

function boot(code, indexedDB, options = {}) {
  let handler;
  const legacy = options.legacy ?? true;
  const localDb = options.localDb || (legacy ? { fhl_wrap_v1: {}, fhl_vault_v1: { iv: [0], ct: [0] } } : {});
  const broadcasts = [];
  let rpcBehavior = options.rpcBehavior || 'ok'; // 'ok' | 'failover' | 'reject'
  let confirmMode = options.confirmMode || 'close'; // 'close' | 'approve' | 'race_approve' | 'deny' | 'mutate_vault'

  const runtime = {
    id: runtimeId,
    getURL: p => base + p,
    lastError: null,
    onMessage: { addListener: fn => { handler = fn; } },
  };
  const callWorker = (msg, sender = internal) => new Promise(resolve => handler(msg, sender, resolve));

  const windows = {
    create: (opts, cb) => {
      windows._lastCreateOpts = opts;
      const winId = 202;
      const u = new URL(opts.url);
      const token = u.searchParams.get('t');
      if (confirmMode === 'close') {
        cb && cb({ id: winId });
        setTimeout(() => windows.onRemoved.listeners.slice().forEach(f => f(winId)), 0);
      } else if (confirmMode === 'race_approve') {
        // Confirm page loads and requests FHL_CONFIRM_DETAILS BEFORE windows.create callback fires!
        callWorker({ type: 'FHL_CONFIRM_DETAILS', token }, confirmSender(winId)).then((details) => {
          windows._lastConfirmDetails = details;
          cb && cb({ id: winId });
          setTimeout(() => {
            callWorker({ type: 'FHL_CONFIRM_RESULT', token, approved: true }, confirmSender(winId));
          }, 0);
        });
      } else if (confirmMode === 'approve' || confirmMode === 'deny') {
        cb && cb({ id: winId });
        setTimeout(async () => {
          windows._lastConfirmDetails = await callWorker({ type: 'FHL_CONFIRM_DETAILS', token }, confirmSender(winId));
          await callWorker({ type: 'FHL_CONFIRM_RESULT', token, approved: confirmMode === 'approve' }, confirmSender(winId));
        }, 0);
      } else if (confirmMode === 'mutate_vault') {
        cb && cb({ id: winId });
        setTimeout(async () => {
          await callWorker({ type: 'FHL_IMPORT_V2', protocol: '2', ...fixtureInput }, internal);
        }, 0);
      }
    },
    update: (_id, _upd, cb) => { cb && cb(); },
    onRemoved: { listeners: [], addListener(f) { this.listeners.push(f); }, removeListener(f) { this.listeners = this.listeners.filter(x => x !== f); } },
    remove: () => {},
  };
  const local = {
    get: async k => Object.fromEntries([].concat(k).filter(n => n in localDb).map(n => [n, localDb[n]])),
    set: async o => Object.assign(localDb, JSON.parse(JSON.stringify(o))),
    remove: async k => { for (const n of [].concat(k)) delete localDb[n]; },
  };
  const rpcCalls = [];
  const context = vm.createContext({
    chrome: { runtime, windows, storage: { local } },
    crypto, CryptoKey, indexedDB, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
    AbortSignal, AbortController, URL, setTimeout, clearTimeout, console,
    fetch: async (url, opts) => {
      const request = JSON.parse(opts.body);
      rpcCalls.push({ url, method: request.method });
      if (request.method === 'condenser_api.get_accounts') {
        const acct = options.getAccount ? options.getAccount(request.params[0][0]) : (request.params[0][0] === fixture.name ? fixture : null);
        return { ok: true, json: async () => ({ id: 1, jsonrpc: '2.0', result: acct ? [acct] : [] }) };
      }
      if (request.method === 'condenser_api.get_dynamic_global_properties') {
        if (rpcBehavior === 'failover' && url.includes('api.hive.blog')) {
          throw new Error('simulated node 0 network down');
        }
        return {
          ok: true,
          json: async () => ({
            id: 1,
            jsonrpc: '2.0',
            result: {
              head_block_number: 90000000,
              head_block_id: '055d4a80112233445566778899aabbccddeeff00',
              total_vesting_fund_hive: '1000000.000 HIVE',
              total_vesting_shares: '2000000000.000000 VESTS',
            },
          }),
        };
      }
      if (request.method === 'condenser_api.broadcast_transaction') {
        if (rpcBehavior === 'reject') {
          return { ok: true, json: async () => ({ id: 1, jsonrpc: '2.0', error: { code: -32000, message: 'missing required authority' } }) };
        }
        if (rpcBehavior === 'failover' && url.includes('api.hive.blog')) {
          throw new Error('simulated broadcast timeout');
        }
        broadcasts.push({ url, trx: request.params[0] });
        return { ok: true, json: async () => ({ id: 1, jsonrpc: '2.0', result: {} }) };
      }
      throw Error('unexpected RPC ' + request.method);
    },
  });
  context.importScripts = url => vm.runInContext(file(url.slice(base.length)), context);
  vm.runInContext(code, context);
  return {
    call: callWorker,
    broadcasts,
    rpcCalls,
    windows,
    setRpcBehavior: b => { rpcBehavior = b; },
    setConfirmMode: m => { confirmMode = m; },
  };
}

function mountPage(worker, existingProvider = undefined, relayOverride = undefined) {
  const docListeners = new Map();
  const winListeners = new Map();
  const attrs = {};
  const pageWindow = {
    location: { origin: 'https://example.test' },
    hive_keychain: existingProvider,
    addEventListener(name, fn) {
      if (!winListeners.has(name)) winListeners.set(name, []);
      winListeners.get(name).push(fn);
    },
    postMessage(data, _origin) {
      queueMicrotask(() => {
        for (const fn of (winListeners.get('message') || []).slice()) {
          fn({ source: pageWindow, data });
        }
      });
    },
  };
  const document = {
    documentElement: {
      setAttribute(k, v) { attrs[k] = String(v); },
      getAttribute(k) { return k in attrs ? attrs[k] : null; },
    },
    addEventListener(name, fn) {
      if (!docListeners.has(name)) docListeners.set(name, []);
      docListeners.get(name).push(fn);
    },
    dispatchEvent(ev) {
      for (const fn of (docListeners.get(ev.type) || []).slice()) fn(ev);
    },
  };
  class CustomEvent { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } }

  // MAIN world: hive_keychain.js
  vm.runInContext(file('content/hive_keychain.js'), vm.createContext({
    window: pageWindow, document, CustomEvent, console, Object,
  }));

  // ISOLATED world: content-script.js
  const isoWindow = {
    location: pageWindow.location,
    postMessage: (data, origin) => pageWindow.postMessage(data, origin),
  };
  vm.runInContext(file('content/content-script.js'), vm.createContext({
    window: isoWindow, document, CustomEvent, console,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage: (msg, cb) => worker.call(msg, relayOverride || relay).then(cb),
      },
    },
  }));

  const callBridge = (method, ...args) => new Promise(resolve => {
    pageWindow.hive_keychain[method](...args, resolve);
  });
  return { pageWindow, document, callBridge };
}

async function main() {
  const db = new IDBFactory();

  // Seed corrupt wrapKey in IDB before booting to verify recovery
  {
    const openReq = db.open('fhl-vault', 1);
    await new Promise((res, rej) => {
      openReq.onupgradeneeded = () => {
        if (!openReq.result.objectStoreNames.contains('vault')) openReq.result.createObjectStore('vault');
      };
      openReq.onsuccess = () => {
        const t = openReq.result.transaction('vault', 'readwrite');
        t.objectStore('vault').put({ corrupt: true }, 'wrapKey');
        t.objectStore('vault').put({ iv: new Uint8Array(12), ct: new Uint8Array(16) }, 'ciphertext');
        t.oncomplete = () => { openReq.result.close(); res(); };
        t.onerror = rej;
      };
      openReq.onerror = rej;
    });
  }

  const localDb = { fhl_wrap_v1: {}, fhl_vault_v1: { iv: [0], ct: [0] } };
  let H = boot(current, db, { localDb });
  let W = H.call;

  // ---- status carries public metadata + build identity ----
  const st = await W({ type: 'FHL_STATUS' });
  check('STATUS returns buildId + protocol', typeof st.buildId === 'string' && st.buildId.startsWith('0.3.0+') && st.protocol === '2', `${st.buildId}/${st.protocol}`);
  check('STATUS detects corrupt IDB wrapKey as unreadable', st.state === 'unreadable');
  check('STATUS legacy distinguishes marker vs ciphertext', st.legacy && st.legacy.ciphertext === true, JSON.stringify(st.legacy));

  // ---- legacy import + protocol mismatch rejected ----
  const legacyImport = await W({ type: 'FHL_IMPORT', ...fixtureInput });
  check('legacy FHL_IMPORT rejected (PROTOCOL_MISMATCH)', legacyImport.success === false && legacyImport.error === 'PROTOCOL_MISMATCH');
  const badProto = await W({ type: 'FHL_IMPORT_V2', protocol: '1', ...fixtureInput });
  check('FHL_IMPORT_V2 with wrong protocol rejected', badProto.success === false && badProto.error === 'PROTOCOL_MISMATCH');

  // ---- sender routing ----
  const mgmtFromRelay = await W({ type: 'FHL_IMPORT_V2', protocol: '2', ...fixtureInput }, relay);
  check('IMPORT from relay context rejected', mgmtFromRelay.success === false && mgmtFromRelay.error === 'SENDER_REJECTED');
  const resetFromRelay = await W({ type: 'FHL_RESET_VAULT' }, relay);
  check('RESET from relay context rejected', resetFromRelay.success === false);
  const outsiderStatus = await W({ type: 'FHL_STATUS' }, outsider);
  check('other-extension sender rejected', outsiderStatus.success === false && outsiderStatus.error === 'SENDER_REJECTED');
  const confirmFromRelay = await W({ type: 'FHL_CONFIRM_RESULT', token: 'abc', approved: true }, relay);
  check('CONFIRM_RESULT from relay context rejected', confirmFromRelay.success === false && confirmFromRelay.error === 'SENDER_REJECTED');

  // ---- bad-checksum WIF rejected ----
  const badWif = fixtureInput.posting.slice(0, -1) + (fixtureInput.posting.slice(-1) === '1' ? '2' : '1');
  const badCheck = await W({ type: 'FHL_IMPORT_V2', protocol: '2', username: fixture.name, posting: badWif });
  check('bad-checksum WIF rejected on FHL_IMPORT_V2', badCheck.success === false && badCheck.error === 'BAD_POSTING_KEY', badCheck.error);

  // ---- multisig weight_threshold > key weight rejected ----
  const msAcct = { ...fixture, posting: { ...fixture.posting, weight_threshold: 2 } };
  const msBoot = boot(current, new IDBFactory(), { getAccount: () => msAcct });
  const msRes = await msBoot.call({ type: 'FHL_IMPORT_V2', protocol: '2', ...fixtureInput });
  check('multisig weight_threshold > key weight rejected', msRes.success === false && msRes.error === 'UNSUPPORTED_MULTISIG', msRes.error);

  // ---- valid import recovers corrupt wrapKey AND wipes legacy ----
  const ok = await W({ type: 'FHL_IMPORT_V2', protocol: '2', ...fixtureInput });
  check('IMPORT_V2 recovers corrupt IDB vault and succeeds', ok.success === true && ok.activeSaved === true, ok.message || '');
  check('import response has no key material', !JSON.stringify(ok).includes(fixtureInput.posting.slice(0, 8)));
  const postSaveStatus = await W({ type: 'FHL_STATUS' });
  check('legacy chrome.storage entries cleared after verified save', postSaveStatus.legacy.ciphertext === false && postSaveStatus.legacy.marker === false);

  // ---- owner / memo / wrong-role refused, previous vault preserved ----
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

  // ---- worker restart: vault reads back both roles ----
  H = boot(current, db, { localDb });
  W = H.call;
  const fresh = await W({ type: 'FHL_STATUS' });
  check('fresh worker STATUS ready with username + roles', fresh.state === 'ready' && fresh.username === fixture.name && fresh.hasPosting === true && fresh.hasActive === true);

  // ---- per-origin Connect prompt (deny -> fails closed; approve -> saves origin and signs) ----
  const deniedConnect = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'posting', message: 'test login' }, relay);
  const stAfterDeny = await W({ type: 'FHL_STATUS' });
  check('unconnected site posting signBuffer prompts to connect and fails closed on deny',
    deniedConnect.success === false && deniedConnect.error === 'USER_DENIED' && stAfterDeny.allowedOrigins.length === 0);

  H.setConfirmMode('approve');
  const login = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'posting', message: 'test login' }, relay);
  const stAfterConnect = await W({ type: 'FHL_STATUS' });
  check('approving Connect prompt saves origin and completes posting signBuffer',
    login.success === true && H.windows._lastConfirmDetails && H.windows._lastConfirmDetails.kind === 'connect' &&
    H.windows._lastConfirmDetails.approveLabel === 'Allow site' &&
    stAfterConnect.allowedOrigins.length === 1 && stAfterConnect.allowedOrigins[0] === 'https://example.test');

  // Now connected origin signs posting ops silently (no confirm window opened)
  H.setConfirmMode('close');
  H.windows._lastConfirmDetails = null;
  const publicKey = ecc.PrivateKey.fromWif(fixtureInput.posting).toPublicKey();
  check('SIGNATURE VERIFIES with independent hive-js verifier', ecc.Signature.fromHex(login.signature).verifyBuffer(Buffer.from('test login'), publicKey) === true);
  check('response carries derived publicKey', login.publicKey === fixture.posting.key_auths[0][0]);

  const bufChallenge = JSON.stringify({ type: 'Buffer', data: Array.from(Buffer.from('binary \u00e9 challenge')) });
  const login2 = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'posting', message: bufChallenge }, relay);
  check('serialized-Buffer challenge decodes + verifies silently on connected site',
    login2.success === true && H.windows._lastConfirmDetails === null &&
    ecc.Signature.fromHex(login2.signature).verifyBuffer(Buffer.from('binary \u00e9 challenge'), publicKey) === true);

  // Lookalike origin is NOT trusted
  const relayEvil = { id: runtimeId, url: 'https://example.test.evil.com/', tab: { id: 70, url: 'https://example.test.evil.com/', windowId: 40 } };
  const evilConnect = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'posting', message: 'x' }, relayEvil);
  check('lookalike origin is not matched by connected site allowlist', evilConnect.success === false && evilConnect.error === 'USER_DENIED');

  const activeLogin = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'active', message: 'x' }, relay);
  check('ACTIVE challenge requires approval (not silently signed)', activeLogin.success === false && activeLogin.error === 'USER_DENIED', activeLogin.message || '');

  const badRole = await W({ type: 'FHL_SIGN_BUFFER', username: fixture.name, authority: 'memo', message: 'x' }, relay);
  check('memo role rejected', badRole.success === false && badRole.error === 'BAD_ROLE');
  const wrongUser = await W({ type: 'FHL_SIGN_BUFFER', username: 'not-me', authority: 'posting', message: 'x' }, relay);
  check('account mismatch rejected', wrongUser.success === false && wrongUser.error === 'ACCOUNT_MISMATCH');

  // ---- dual-extension guard: existing window.hive_keychain preserved + content-script stays silent ----
  const existingProvider = { sentinel: true };
  const dual = mountPage(H, existingProvider);
  let dualFired = false;
  dual.pageWindow.addEventListener('message', () => { dualFired = true; });
  dual.document.dispatchEvent({ type: 'swHandshake_hive' });
  dual.document.dispatchEvent({ type: 'swRequest_hive', detail: { request_id: 1, type: 'signBuffer', username: fixture.name, message: 'x', method: 'Posting' } });
  await new Promise(r => setTimeout(r, 20));
  check('dual-extension guard preserves provider and suppresses relay', dual.pageWindow.hive_keychain === existingProvider && dualFired === false);

  // ---- full-stack bridge -> content-script -> worker -> confirm -> broadcast ----
  const { pageWindow, callBridge } = mountPage(H);

  // 1. Handshake
  const hsOk = await new Promise(resolve => {
    pageWindow.hive_keychain.requestHandshake(() => resolve(true));
  });
  check('bridge requestHandshake fires callback', hsOk === true);

  // 2. SignBuffer with null username
  const nullLogin = await callBridge('requestSignBuffer', null, 'splinterlands-login', 'Posting');
  check('bridge requestSignBuffer(null) succeeds with Keychain shape',
    nullLogin.success === true && nullLogin.error === null && nullLogin.data.username === fixture.name &&
    ecc.Signature.fromHex(nullLogin.result).verifyBuffer(Buffer.from('splinterlands-login'), publicKey) === true);

  // 3. CustomJson (posting sm_battle, null user) -> silent + unwrapped tx_id
  const cjRes = await callBridge('requestCustomJson', null, 'sm_battle', 'Posting', '{"match":"1"}', 'Battle');
  const lastCj = H.broadcasts[H.broadcasts.length - 1];
  check('bridge requestCustomJson(null, posting) broadcasts silently with unwrapped tx_id',
    cjRes.success === true && cjRes.error === null && typeof cjRes.result.id === 'string' && cjRes.result.id.length === 40 &&
    cjRes.result.id === cjRes.result.tx_id && lastCj.trx.operations[0][1].required_posting_auths[0] === fixture.name);

  // 4. Transfer with confirm race (FHL_CONFIRM_DETAILS arrives BEFORE windows.create callback)
  H.setConfirmMode('race_approve');
  const trRes = await new Promise(resolve => pageWindow.hive_keychain.requestTransfer(fixture.name, 'bob', '1.250', 'hi bob', 'HIVE', resolve, true));
  const lastTr = H.broadcasts[H.broadcasts.length - 1];
  check('bridge requestTransfer survives confirm-window race + broadcasts',
    trRes.success === true && trRes.error === null && H.windows._lastConfirmDetails &&
    H.windows._lastConfirmDetails.summary.title === 'Transfer' && lastTr.trx.operations[0][0] === 'transfer' &&
    lastTr.trx.operations[0][1].amount === '1.250 HIVE');

  // 5. Encrypted #memo refused before confirm/broadcast
  const countBeforeMemo = H.broadcasts.length;
  const memoRes = await callBridge('requestTransfer', fixture.name, 'bob', '1.000', '#secret', 'HIVE');
  check('bridge requestTransfer with #memo refused explicitly',
    memoRes.success === false && memoRes.error === 'unsupported' && H.broadcasts.length === countBeforeMemo);

  // 6. Denied + mid-prompt vault replacement fail closed
  H.setConfirmMode('deny');
  const denyRes = await callBridge('requestTransfer', fixture.name, 'bob', '1.000', '', 'HIVE');
  check('bridge requestTransfer denied fails closed', denyRes.success === false && H.broadcasts.length === countBeforeMemo);

  H.setConfirmMode('mutate_vault');
  const staleRes = await callBridge('requestTransfer', fixture.name, 'bob', '1.000', '', 'HIVE');
  check('bridge requestTransfer cancelled when vault replaced mid-prompt', staleRes.success === false && H.broadcasts.length === countBeforeMemo);

  // 7. Post: parent_username -> parent_author; comment_options refused
  const postRes = await callBridge('requestPost', fixture.name, '', 'reply body', 'hive-123', 'alice', '{}', 're-alice', '');
  const lastPost = H.broadcasts[H.broadcasts.length - 1];
  check('bridge requestPost maps parent_username to parent_author',
    postRes.success === true && lastPost.trx.operations[0][0] === 'comment' && lastPost.trx.operations[0][1].parent_author === 'alice');
  const postOptsErr = await callBridge('requestPost', fixture.name, 'title', 'body', 'blog', null, '{}', 'slug', JSON.stringify({ allow_votes: true }));
  check('bridge requestPost refuses non-empty comment_options explicitly', postOptsErr.success === false && postOptsErr.error === 'unsupported');

  // 8. Delegation: HP -> VESTS conversion
  H.setConfirmMode('approve');
  const delRes = await callBridge('requestDelegation', fixture.name, 'delegatee1', '10.000', 'HP');
  const lastDel = H.broadcasts[H.broadcasts.length - 1];
  check('bridge requestDelegation converts HP to VESTS',
    delRes.success === true && lastDel.trx.operations[0][0] === 'delegate_vesting_shares' &&
    lastDel.trx.operations[0][1].vesting_shares === '20000.000000 VESTS');

  // 9. Savings deposit + withdraw (with request_id)
  const savDep = await callBridge('requestSavingsOperation', fixture.name, fixture.name, '2.000', 'HBD', 'deposit', 'save');
  const opDep = H.broadcasts[H.broadcasts.length - 1].trx.operations[0];
  const savWith = await callBridge('requestSavingsOperation', fixture.name, fixture.name, '1.000', 'HBD', 'withdraw', 'out');
  const opWith = H.broadcasts[H.broadcasts.length - 1].trx.operations[0];
  check('bridge requestSavingsOperation maps deposit/withdraw + request_id',
    savDep.success === true && opDep[0] === 'transfer_to_savings' &&
    savWith.success === true && opWith[0] === 'transfer_from_savings' && typeof opWith[1].request_id === 'number');

  // 10. requestSignTx (Splinterlands / dApp pre-built tx signing without broadcasting)
  H.setRpcBehavior('ok');
  const countBeforeSignTx = H.broadcasts.length;
  const postingTx = {
    ref_block_num: 1234,
    ref_block_prefix: 567890,
    expiration: '2026-12-03T23:59:00.000Z',
    operations: [['custom_json', { id: 'sm_battle', required_auths: [], required_posting_auths: [fixture.name], json: '{"match":"1"}' }]],
  };
  const signTxPost = await callBridge('requestSignTx', fixture.name, postingTx, 'Posting');
  check('bridge requestSignTx (posting, silent, .000Z expiration) signs without broadcasting',
    signTxPost.success === true && signTxPost.error === null && Array.isArray(signTxPost.result.signatures) &&
    signTxPost.result.signatures[0].length === 130 && H.broadcasts.length === countBeforeSignTx);

  H.setConfirmMode('approve');
  const activeTx = {
    ref_block_num: 1234,
    ref_block_prefix: 567890,
    expiration: '2026-12-03T23:59:00',
    extensions: [],
    operations: [['transfer', { from: fixture.name, to: 'bob', amount: '1.000 HIVE', memo: '' }]],
  };
  const signTxActive = await callBridge('requestSignTx', fixture.name, activeTx, 'Active');
  check('bridge requestSignTx (active transfer) prompts and signs without broadcasting',
    signTxActive.success === true && signTxActive.result.signatures.length === 1 &&
    H.broadcasts.length === countBeforeSignTx && !('focused' in H.windows._lastCreateOpts));

  const authChangeTx = {
    ref_block_num: 1234, ref_block_prefix: 567890, expiration: '2026-12-03T23:59:00', extensions: [],
    operations: [['account_update', { account: fixture.name, active: { weight_threshold: 1, account_auths: [], key_auths: [] }, memo_key: fixture.memo_key, json_metadata: '{}' }]],
  };
  const signTxAuth = await callBridge('requestSignTx', fixture.name, authChangeTx, 'Active');
  check('bridge requestSignTx blocks authority changes', signTxAuth.success === false && signTxAuth.error === 'BLOCKED_AUTHORITY_CHANGE');

  const memoTx = {
    ref_block_num: 1234, ref_block_prefix: 567890, expiration: '2026-12-03T23:59:00', extensions: [],
    operations: [['transfer', { from: fixture.name, to: 'bob', amount: '1.000 HIVE', memo: '#secret' }]],
  };
  const signTxMemo = await callBridge('requestSignTx', fixture.name, memoTx, 'Active');
  check('bridge requestSignTx refuses #memo explicitly', signTxMemo.success === false && signTxMemo.error === 'UNSUPPORTED');

  const foreignTx = {
    ref_block_num: 1234, ref_block_prefix: 567890, expiration: '2026-12-03T23:59:00', extensions: [],
    operations: [['vote', { voter: 'mallory', author: 'bob', permlink: 'hi', weight: 1000 }]],
  };
  const signTxForeign = await callBridge('requestSignTx', null, foreignTx, 'Posting');
  check('bridge requestSignTx rejects foreign op signer', signTxForeign.success === false && signTxForeign.error === 'SIGNER_MISMATCH');

  H.setConfirmMode('deny');
  const multiActiveTx = {
    ref_block_num: 1234, ref_block_prefix: 567890, expiration: '2026-12-03T23:59:00', extensions: [],
    operations: [
      ['custom_json', { id: 'ssc-mainnet-hive', required_auths: [fixture.name], required_posting_auths: [], json: JSON.stringify({ contractName: 'tokens', contractAction: 'stake', contractPayload: { to: fixture.name, symbol: 'SPS', quantity: '1' } }) }],
      ['custom_json', { id: 'ssc-mainnet-hive', required_auths: [fixture.name], required_posting_auths: [], json: JSON.stringify({ contractName: 'tokens', contractAction: 'stake', contractPayload: { to: fixture.name, symbol: 'DEC', quantity: '1' } }) }],
    ],
  };
  const signTxMulti = await callBridge('requestSignTx', fixture.name, multiActiveTx, 'Active');
  check('bridge requestSignTx multi-op active always prompts', signTxMulti.success === false && signTxMulti.error === 'USER_DENIED');

  // 10b. Scoped requestBroadcast (v0.3.0): posting-authority ops only, one tx per call.
  H.setConfirmMode('close');
  const countBeforeBroadcast = H.broadcasts.length;
  const bcComment = await callBridge('requestBroadcast', fixture.name, [
    ['comment', { parent_author: '', parent_permlink: 'hive-123', author: fixture.name, permlink: 'bc-post', title: 'Hi', body: 'via broadcast', json_metadata: '{}' }],
  ], 'Posting');
  const lastBc = H.broadcasts[H.broadcasts.length - 1];
  check('bridge requestBroadcast single comment broadcasts silently on connected site',
    bcComment.success === true && bcComment.error === null && typeof bcComment.result.id === 'string' && bcComment.result.id.length === 40 &&
    H.broadcasts.length === countBeforeBroadcast + 1 && lastBc.trx.operations.length === 1 &&
    lastBc.trx.operations[0][0] === 'comment' && lastBc.trx.operations[0][1].author === fixture.name);

  const bcBundle = await callBridge('requestBroadcast', fixture.name, [
    ['comment', { parent_author: '', parent_permlink: 'hive-123', author: fixture.name, permlink: 'bc-post-2', title: 'Hi 2', body: 'bundled', json_metadata: '{}' }],
    ['comment_options', { author: fixture.name, permlink: 'bc-post-2', max_accepted_payout: '1000000.000 HBD', percent_hbd: 10000, allow_votes: true, allow_curation_rewards: true, extensions: [] }],
  ], 'Posting');
  const lastBundle = H.broadcasts[H.broadcasts.length - 1];
  check('bridge requestBroadcast comment+comment_options bundle lands as ONE tx',
    bcBundle.success === true && H.broadcasts.length === countBeforeBroadcast + 2 &&
    lastBundle.trx.operations.length === 2 && lastBundle.trx.operations[0][0] === 'comment' &&
    lastBundle.trx.operations[1][0] === 'comment_options');

  const bcTransfer = await callBridge('requestBroadcast', fixture.name, [
    ['transfer', { from: fixture.name, to: 'bob', amount: '1.000 HIVE', memo: '' }],
  ], 'Posting');
  check('bridge requestBroadcast refuses active transfer op (posting-only invariant)',
    bcTransfer.success === false && bcTransfer.error === 'ROLE_MISMATCH' && H.broadcasts.length === countBeforeBroadcast + 2);

  const bcActiveCj = await callBridge('requestBroadcast', fixture.name, [
    ['custom_json', { id: 'ssc-mainnet-hive', required_auths: [fixture.name], required_posting_auths: [], json: '{}' }],
  ], 'Active');
  check('bridge requestBroadcast refuses active custom_json (required_auths)',
    bcActiveCj.success === false && bcActiveCj.error === 'ROLE_MISMATCH');

  const bcAuth = await callBridge('requestBroadcast', fixture.name, [
    ['account_update', { account: fixture.name, active: { weight_threshold: 1, account_auths: [], key_auths: [] }, memo_key: fixture.memo_key, json_metadata: '{}' }],
  ], 'Posting');
  check('bridge requestBroadcast blocks authority changes',
    bcAuth.success === false && bcAuth.error === 'BLOCKED_AUTHORITY_CHANGE');

  const bcForeign = await callBridge('requestBroadcast', null, [
    ['vote', { voter: 'mallory', author: 'bob', permlink: 'hi', weight: 1000 }],
  ], 'Posting');
  check('bridge requestBroadcast rejects foreign op signer',
    bcForeign.success === false && bcForeign.error === 'SIGNER_MISMATCH');

  const bcBadShape = await callBridge('requestBroadcast', fixture.name, [], 'Posting');
  check('bridge requestBroadcast empty ops array rejected client-side',
    bcBadShape.success === false && bcBadShape.error === 'invalid_request' && H.broadcasts.length === countBeforeBroadcast + 2);

  // Unconnected origin: broadcast follows the same Connect-site flow as silent ops
  const relayBlog = { id: runtimeId, url: 'https://blog.example.test/', tab: { id: 71, url: 'https://blog.example.test/', windowId: 41 } };
  const pageBlog = mountPage(H, undefined, relayBlog);
  H.setConfirmMode('approve');
  const bcConnect = await pageBlog.callBridge('requestBroadcast', fixture.name, [
    ['vote', { voter: fixture.name, author: 'alice', permlink: 'p', weight: 1000 }],
  ], 'Posting');
  check('bridge requestBroadcast on unconnected site prompts Connect and works on approve',
    bcConnect.success === true && H.windows._lastConfirmDetails && H.windows._lastConfirmDetails.kind === 'connect');
  H.setConfirmMode('deny');
  await W({ type: 'FHL_REMOVE_ORIGIN', origin: 'https://blog.example.test' }, internal);
  const bcConnectDeny = await pageBlog.callBridge('requestBroadcast', fixture.name, [
    ['vote', { voter: fixture.name, author: 'alice', permlink: 'p2', weight: 1000 }],
  ], 'Posting');
  check('bridge requestBroadcast on unconnected site fails closed on deny',
    bcConnectDeny.success === false && bcConnectDeny.error === 'USER_DENIED');
  await W({ type: 'FHL_REMOVE_ORIGIN', origin: 'https://blog.example.test' }, internal);

  // 11. Log out / pause signing + log back in (survives worker restart)
  const loStatus = await W({ type: 'FHL_LOGOUT' });
  check('FHL_LOGOUT sets state to logged_out while keeping account info', loStatus.state === 'logged_out' && loStatus.username === fixture.name);
  const loBuf = await callBridge('requestSignBuffer', fixture.name, 'login-while-paused', 'Posting');
  const loTx = await callBridge('requestSignTx', fixture.name, postingTx, 'Posting');
  const loCj = await callBridge('requestCustomJson', fixture.name, 'sm_battle', 'Posting', '{}', 'Battle');
  check('logged_out refuses signBuffer, signTx, and custom_json with LOGGED_OUT',
    loBuf.success === false && loBuf.error === 'LOGGED_OUT' &&
    loTx.success === false && loTx.error === 'LOGGED_OUT' &&
    loCj.success === false && loCj.error === 'LOGGED_OUT');

  // Restart worker while logged out: state & connected sites persist, then FHL_LOGIN restores signing
  H = boot(current, db, { localDb });
  W = H.call;
  const page2 = mountPage(H);
  const persistedLo = await W({ type: 'FHL_STATUS' });
  check('logged_out state and connected sites persist across worker restart',
    persistedLo.state === 'logged_out' && persistedLo.allowedOrigins.includes('https://example.test'));
  const liStatus = await W({ type: 'FHL_LOGIN' });
  const resumedBuf = await page2.callBridge('requestSignBuffer', fixture.name, 'login-resumed', 'Posting');
  check('FHL_LOGIN restores ready state and signing works again', liStatus.state === 'ready' && resumedBuf.success === true);

  // 11b. Remove connected site from popup (relay blocked; extension page removes it & next posting op prompts again)
  const remRelay = await W({ type: 'FHL_REMOVE_ORIGIN', origin: 'https://example.test' }, relay);
  check('FHL_REMOVE_ORIGIN from relay context rejected', remRelay.success === false && remRelay.error === 'SENDER_REJECTED');
  const remOk = await W({ type: 'FHL_REMOVE_ORIGIN', origin: 'https://example.test' }, internal);
  H.setConfirmMode('close');
  const afterRemSign = await page2.callBridge('requestSignBuffer', fixture.name, 'after-remove', 'Posting');
  check('FHL_REMOVE_ORIGIN removes origin and forces Connect prompt again',
    remOk.success === true && remOk.allowedOrigins.length === 0 && afterRemSign.success === false && afterRemSign.error === 'USER_DENIED');

  // Re-approve site for RPC failover test
  H.setConfirmMode('approve');
  await page2.callBridge('requestSignBuffer', fixture.name, 're-connect', 'Posting');

  // 12. RPC failover + chain rejection
  H.setRpcBehavior('failover');
  const failOverRes = await page2.callBridge('requestVote', fixture.name, 'hello', 'stoodkev', 5000);
  const lastVote = H.broadcasts[H.broadcasts.length - 1];
  check('RPC failover falls back to secondary node on network error',
    failOverRes.success === true && lastVote.url.includes('api.deathwing.me'));

  H.setRpcBehavior('reject');
  const callsBeforeReject = H.rpcCalls.length;
  const rejectRes = await page2.callBridge('requestVote', fixture.name, 'hello', 'stoodkev', 5000);
  const rejectBroadcasts = H.rpcCalls.slice(callsBeforeReject).filter(c => c.method === 'condenser_api.broadcast_transaction');
  check('RPC chain rejection fails immediately without retrying secondary nodes',
    rejectRes.success === false && rejectRes.error === 'BROADCAST_REJECTED' && rejectBroadcasts.length === 1);

  // ---- management ops from extension page still work ----
  H.setRpcBehavior('ok');
  const reset = await W({ type: 'FHL_RESET_VAULT' });
  check('RESET from extension page works + wipes legacy', reset.success === true);
  const cleared = await W({ type: 'FHL_STATUS' });
  check('after reset: empty, no legacy, no allowedOrigins',
    cleared.state === 'empty' && cleared.legacy.ciphertext === false && cleared.allowedOrigins.length === 0);

  console.log(fails === 0 ? '\nALL ACCEPTANCE CHECKS PASS' : `\n${fails} FAILURES`);
  process.exit(fails ? 1 : 0);
}
main().catch(e => { console.error('PROBE ERROR', e.name, e.message); process.exitCode = 1; });
