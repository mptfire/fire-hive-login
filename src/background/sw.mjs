// Fire Hive Login — MV3 service worker: the signing engine.
// Keys never leave this context.
//
// v0.1.5 (senior review, task packet):
//  - sender routing BY OPERATION: signing requests may come from the content script
//    (tab URL = the dApp's HTTPS origin); management/import/approval only from our pages.
//  - compiled build identity (__FHL_BUILD_ID__ / __FHL_PROTOCOL__) returned by status;
//    import uses a NEW message name (FHL_IMPORT_V2) that older workers cannot answer,
//    and this worker REJECTS the legacy FHL_IMPORT name before any validation or write.
//  - buffer signing: single sha256 over the decoded challenge bytes (v0.1.4 double-hashed);
//    response carries the derived public key for dApp-side verification.

import { classify, isAuthorityChange, requiredAuthority } from '../lib/policy.mjs'
import { getStatus, saveKeys, loadKeys, clearKeys, isWellFormedWif } from '../lib/vault.mjs'
import { signBroadcast, signBuffer, verifyKeyRole } from '../lib/sign.mjs'

const BUILD_ID = typeof __FHL_BUILD_ID__ !== 'undefined' ? __FHL_BUILD_ID__ : 'dev'
const PROTOCOL = typeof __FHL_PROTOCOL__ !== 'undefined' ? __FHL_PROTOCOL__ : 'dev'

let signerReady = false
let signerError = null
try {
  // Chromium: classic service worker loads the vendor bundles via importScripts.
  // Firefox: the manifest lists vendor/buffer.js and vendor/hive-tx.min.js as ordered
  // background scripts BEFORE this file, so `hiveTx` is already defined (importScripts
  // is unavailable in Firefox event pages).
  if (typeof hiveTx === 'undefined') {
    importScripts(chrome.runtime.getURL('vendor/buffer.js'))
    importScripts(chrome.runtime.getURL('vendor/hive-tx.min.js'))
  }
  signerReady = typeof hiveTx !== 'undefined' && typeof hiveTx.Transaction === 'function' && typeof hiveTx.PrivateKey === 'function'
  if (!signerReady) signerError = 'signing library did not expose Transaction/PrivateKey'
} catch (e) {
  signerError = 'signing library failed to load: ' + (e && e.message)
}

// ---- sender classification ----
// Our own extension pages (popup/import/confirm) have an extension:// URL.
// The content script runs in the dApp's tab: same extension id, HTTPS tab URL.
function isExtensionPage(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false
  const url = sender.tab && sender.tab.url ? sender.tab.url : (sender.url || '')
  return url.startsWith(chrome.runtime.getURL(''))
}
function isContentScript(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false
  return Boolean(sender.tab && sender.tab.id !== undefined && !isExtensionPage(sender))
}
function pageWindowId(sender) { return sender && sender.tab ? sender.tab.windowId : undefined }

// ---- confirmation lifecycle ----
const pending = new Map()       // token -> { resolve, reason, summary, opRaw, requesterTabId, vaultRev, origin, expires }
const confirmTokens = new Map() // windowId -> token
let vaultRevision = 0
const CONFIRM_TTL_MS = 2 * 60 * 1000

function summarize(opName, opData, account) {
  const d = opData || {}
  switch (opName) {
    case 'transfer': return { title: 'Transfer', lines: [`From: @${account}`, `To: @${d.to || '?'}`, `Amount: ${d.amount || '?'}`, `Memo: ${d.memo || '—'}`] }
    case 'transfer_to_savings': return { title: 'Move to savings', lines: [`To: @${d.to || account}`, `Amount: ${d.amount || '?'}`] }
    case 'transfer_from_savings': return { title: 'Withdraw from savings', lines: [`To: @${d.to || account}`, `Amount: ${d.amount || '?'}`] }
    case 'withdraw_vesting': return { title: 'Power down', lines: [`Account: @${d.account || account}`, `Amount: ${d.vesting_shares || '?'}`] }
    case 'delegate_vesting_shares': return { title: 'Delegate power', lines: [`To: @${d.delegatee || '?'}`, `Amount: ${d.vesting_shares || '?'}`] }
    case 'limit_order_create':
    case 'limit_order_create2': return { title: 'Market sell order', lines: [`Sell: ${d.amount_to_sell || '?'}`, `Receive: ${d.min_to_receive || '?'}`] }
    case 'account_witness_vote': return { title: 'Witness vote', lines: [`Witness: @${d.witness || '?'}`, `Approve: ${d.approve ? 'yes' : 'no'}`] }
    case 'account_witness_proxy': return { title: 'Set proxy', lines: [`Proxy: @${d.proxy || '(none)'}`] }
    case 'update_proposal_votes': return { title: 'Proposal vote', lines: [`Proposals: ${JSON.stringify(d.proposal_ids || [])}`] }
    case 'custom_json': {
      let parsed = null
      try { parsed = typeof d.json === 'string' ? JSON.parse(d.json) : d.json } catch {}
      let contract = '?', action = '?', payload = {}
      if (Array.isArray(parsed)) { contract = String(parsed[0] || '?'); action = String(parsed[1] || '?'); payload = parsed[2] || {} }
      else if (parsed && parsed.contractName) { contract = parsed.contractName; action = parsed.contractAction; payload = parsed.contractPayload || {} }
      const qty = payload && (payload.quantity || payload.amount || '?')
      const sym = payload && (payload.symbol || payload.currency || '')
      const to = payload && (payload.to || payload.receiver || '')
      return { title: `Hive-Engine: ${action}`, lines: [`Contract: ${contract}`, `Quantity: ${qty} ${sym}`, to ? `To: @${to}` : ''].filter(Boolean) }
    }
    default: return { title: opName, lines: ['(details below)'] }
  }
}

function askConfirm(op, reason, requesterTabId, origin) {
  return new Promise((resolve) => {
    const token = Array.from(crypto.getRandomValues(new Uint8Array(24))).map(b => b.toString(16).padStart(2, '0')).join('')
    const d = op[1] || {}
    const account = d.from || d.account || d.delegator || d.voter || (d.required_auths || [])[0] || (d.required_posting_auths || [])[0] || '?'
    pending.set(token, {
      resolve, reason, summary: summarize(op[0], d, account), opRaw: op,
      requesterTabId, vaultRev: vaultRevision, origin: origin || 'unknown origin',
      expires: Date.now() + CONFIRM_TTL_MS,
    })
    chrome.windows.create({
      url: chrome.runtime.getURL('public/confirm.html') + '?t=' + token,
      type: 'popup', width: 460, height: 380, focused: true,
    }, (win) => {
      confirmTokens.set(win.id, token)
      const onRemoved = (removedId) => {
        if (removedId !== win.id) return
        chrome.windows.onRemoved.removeListener(onRemoved)
        const p = pending.get(token)
        if (p) { pending.delete(token); confirmTokens.delete(win.id); p.resolve({ approved: false, why: 'closed' }) }
      }
      chrome.windows.onRemoved.addListener(onRemoved)
    })
    setTimeout(() => {
      const p = pending.get(token)
      if (p) { pending.delete(token); p.resolve({ approved: false, why: 'expired' }) }
    }, CONFIRM_TTL_MS + 500)
  })
}

function cancelPending(why) {
  for (const [token, p] of pending) { pending.delete(token); p.resolve({ approved: false, why }) }
  confirmTokens.clear()
}

// ---- public status (one representation for popup + import page) ----
async function publicStatus() {
  const s = await getStatus()
  return {
    state: s.state, reason: s.reason || null, legacy: s.legacy,
    username: s.keys ? s.keys.username : null,
    hasPosting: Boolean(s.keys && s.keys.posting),
    hasActive: Boolean(s.keys && s.keys.active),
    signerReady, signerError,
    buildId: BUILD_ID, protocol: PROTOCOL,
  }
}

// ---- single message router ----
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  ;(async () => {
    try {
      const reply = await route(msg, sender)
      sendResponse({ success: true, ...reply })
    } catch (err) {
      sendResponse({
        success: false,
        error: (err && (err.code || err.name)) || 'Error',
        message: String((err && err.message) || err),
        buildId: BUILD_ID, protocol: PROTOCOL,
      })
    }
  })()
  return true
})

function assertSigner() {
  if (!signerReady) throw { code: 'SIGNER_UNAVAILABLE', message: signerError || 'signer not ready' }
}

async function route(msg, sender) {
  const type = msg && msg.type

  // ---- allowed from any extension context (read-only, public metadata) ----
  if (type === 'FHL_STATUS') {
    if (!isExtensionPage(sender) && !isContentScript(sender)) throw { code: 'SENDER_REJECTED', message: 'sender is not this extension' }
    return publicStatus()
  }

  // ---- management: ONLY from our own extension pages ----
  if (isExtensionPage(sender)) {
    if (type === 'FHL_CONFIRM_DETAILS') {
      const token = confirmTokens.get(pageWindowId(sender))
      const p = token && pending.get(token)
      if (!p) throw { code: 'NO_PENDING', message: 'no pending confirmation for this window' }
      if (p.expires < Date.now()) { pending.delete(token); throw { code: 'NO_PENDING', message: 'confirmation expired' } }
      return { reason: p.reason, summary: p.summary, origin: p.origin, opRaw: p.opRaw }
    }
    if (type === 'FHL_CONFIRM_RESULT') {
      const token = confirmTokens.get(pageWindowId(sender))
      const p = token && pending.get(token)
      if (!p) throw { code: 'NO_PENDING', message: 'no pending confirmation for this window' }
      pending.delete(token); confirmTokens.delete(pageWindowId(sender))
      p.resolve({ approved: Boolean(msg.approved), why: msg.approved ? 'approved' : 'denied', vaultRev: p.vaultRev })
      return { confirmed: true }
    }
    if (type === 'FHL_OPEN_IMPORT') {
      await chrome.tabs.create({ url: chrome.runtime.getURL('public/import.html'), active: true })
      return { opened: true }
    }
    if (type === 'FHL_GET_USER') return publicStatus()

    // Legacy import name: a page from an older build. Refuse BEFORE touching anything.
    if (type === 'FHL_IMPORT') {
      throw { code: 'PROTOCOL_MISMATCH', message: 'this import page is from an older build — reload the extension and reopen Manage keys' }
    }

    if (type === 'FHL_IMPORT_V2') {
      assertSigner()
      if (String(msg.protocol) !== String(PROTOCOL)) {
        throw { code: 'PROTOCOL_MISMATCH', message: 'import protocol mismatch — reload the extension and reopen Manage keys' }
      }
      const { username, posting, active } = msg
      if (!username || !/^[a-z0-9.-]{3,16}$/.test(username)) throw { code: 'BAD_USERNAME', message: 'invalid username' }
      const postingWif = String(posting || '').trim()
      const activeWif = String(active || '').trim()
      if (!isWellFormedWif(postingWif)) throw { code: 'BAD_POSTING_KEY', message: 'posting key is not a well-formed WIF' }
      if (activeWif && !isWellFormedWif(activeWif)) throw { code: 'BAD_ACTIVE_KEY', message: 'active key is not a well-formed WIF' }

      // Verify against on-chain authorities BEFORE any write.
      const postingRole = await verifyKeyRole(username, postingWif)
      if (postingRole !== 'posting') throw { code: 'ROLE_MISMATCH', message: `the first key is the account's ${postingRole} key, not posting` }
      if (activeWif) {
        const activeRole = await verifyKeyRole(username, activeWif)
        if (activeRole !== 'active') throw { code: 'ROLE_MISMATCH', message: `the second key is the account's ${activeRole} key, not active` }
      }
      // saveKeys stages + verifies by fresh read+decrypt; a failure leaves the previous vault intact.
      await saveKeys({ username, posting: postingWif, active: activeWif || null })
      vaultRevision++; cancelPending('keys replaced')
      return { saved: true, username, activeSaved: Boolean(activeWif) }
    }

    if (type === 'FHL_RESET_VAULT') {
      await clearKeys()
      vaultRevision++; cancelPending('vault reset')
      return { cleared: true }
    }
  }

  // ---- signing: ONLY from the content script (dApp tab) ----
  if (isContentScript(sender)) {
    if (type === 'FHL_SIGN_BUFFER') {
      assertSigner()
      const { username, message, authority } = msg
      const role = authority === 'active' ? 'active' : authority === 'posting' ? 'posting' : null
      if (!role) throw { code: 'BAD_ROLE', message: `unsupported key role "${authority}"` }
      const keys = await loadKeys()
      if (keys.username !== username) throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${username}` }
      if (role === 'active' && !keys.active) throw { code: 'MISSING_KEY', message: 'the active key is not imported' }

      if (role === 'active') {
        const origin = sender.tab.url ? new URL(sender.tab.url).origin : 'unknown origin'
        const d = await askConfirm(['signBuffer(active)', { message: String(message).slice(0, 300) }],
          'sign an arbitrary message with your ACTIVE key', sender.tab.id, origin)
        if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
        if (d.vaultRev !== vaultRevision) throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open' }
      }
      const fresh = await loadKeys()
      const { signature, publicKey } = await signBuffer(message, role === 'active' ? fresh.active : fresh.posting)
      return { signature, publicKey, username: fresh.username }
    }

    if (type === 'FHL_SIGN') {
      assertSigner()
      const { op, username } = msg
      if (!Array.isArray(op) || op.length !== 2 || typeof op[0] !== 'string' || !op[1]) {
        throw { code: 'BAD_OP', message: 'op must be [name, data]' }
      }
      const opName = op[0]
      const opData = op[1]
      if (isAuthorityChange(opName, opData)) {
        throw { code: 'BLOCKED_AUTHORITY_CHANGE', message: 'Fire Hive Login never signs authority changes — use your owner key from KeePassXC' }
      }
      const authority = requiredAuthority(opName, opData)
      if (authority === 'unknown') throw { code: 'UNKNOWN_AUTHORITY', message: `cannot establish which key "${opName}" needs — refusing` }
      const keys = await loadKeys()
      if (username && keys.username !== username) throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${username}` }
      if (!keys[authority]) throw { code: 'MISSING_KEY', message: `this op needs the ${authority} key, which is not imported` }

      const decision = classify(opName, opData, authority)
      if (decision.prompt) {
        const origin = sender.tab.url ? new URL(sender.tab.url).origin : 'unknown origin'
        const d = await askConfirm(op, decision.reason, sender.tab.id, origin)
        if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
        if (d.vaultRev !== vaultRevision) throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open — request cancelled' }
      }
      const fresh = await loadKeys()
      if (!fresh[authority]) throw { code: 'MISSING_KEY', message: 'keys changed during approval' }
      const result = await signBroadcast(op, fresh[authority])
      return { result }
    }
  }

  throw { code: 'SENDER_REJECTED', message: `operation "${type}" is not allowed from this context` }
}
