// Fire Hive Login — MV3 service worker: the signing engine.
// Keys never leave this context. Every internal message is sender-validated.
//
// Review fixes (v0.1.4):
//  - vault → IndexedDB (CryptoKey survives structured clone), explicit empty/ready/unreadable
//  - signing uses the real hive-tx API; RPC {error} → failure; Buffer polyfill loaded first
//  - import verifies the WIF's derived pubkey against the account's on-chain authorities
//    (owner/memo refused, ambiguous roles refused, wrong account refused)
//  - confirmation: one-use, bound to the extension confirm page + vault revision,
//    op kept OUT of the URL, key fetched only AFTER approval, cancelled on revoke/replace
//  - FHL_SIGN_BUFFER with active authority REQUIRES approval (opaque bytes under a spend key)

import { classify, isAuthorityChange, requiredAuthority } from '../lib/policy.mjs'
import { getStatus, saveKeys, loadKeys, clearKeys, isWellFormedWif, VaultError } from '../lib/vault.mjs'
import { signBroadcast, signBufferHex, verifyKeyRole, SignError } from '../lib/sign.mjs'

let signerReady = false
let signerError = null
try {
  importScripts(chrome.runtime.getURL('vendor/buffer.js'))
  importScripts(chrome.runtime.getURL('vendor/hive-tx.min.js'))
  signerReady = typeof hiveTx !== 'undefined' && typeof hiveTx.Transaction === 'function'
  if (!signerReady) signerError = 'signing library did not expose Transaction'
} catch (e) {
  signerError = 'signing library failed to load: ' + (e && e.message)
}

// ---- sender validation: only our own extension pages may talk to us ----
function isInternalSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false
  const url = sender.tab && sender.tab.url ? sender.tab.url : (sender.url || '')
  return url.startsWith(chrome.runtime.getURL(''))
}

// ---- confirmation lifecycle ----
// One-use tokens bound to: the exact extension confirm page, the requester tab,
// and the vault revision at request time. Key is fetched only after approval.
const pending = new Map()       // token -> { resolve, reason, summary, requesterTabId, vaultRev }
const confirmTokens = new Map() // windowId -> token
let vaultRevision = 0
const CONFIRM_TTL_MS = 2 * 60 * 1000

function bumpRevision() { vaultRevision++ }

// Human-readable summary for the funds-out prompt. Never raw JSON alone.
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
      const action = Array.isArray(parsed) ? String(parsed[0]) : (parsed && parsed.contractAction) || '?'
      const payload = Array.isArray(parsed) && parsed[1] && parsed[1].contractPayload ? parsed[1].contractPayload : (parsed || {})
      const qty = payload && (payload.quantity || payload.amount || '?')
      const sym = payload && (payload.symbol || payload.currency || '')
      const to = payload && (payload.to || payload.receiver || '')
      return { title: `Hive-Engine: ${action}`, lines: [`Contract: ${Array.isArray(parsed) && parsed[1] ? parsed[1].contractName : (parsed && parsed.contractName) || '?'}`, `Quantity: ${qty} ${sym}`, to ? `To: @${to}` : ''].filter(Boolean) }
    }
    default: return { title: opName, lines: ['(details below)'] }
  }
}

function askConfirm(op, reason, requesterTabId, origin) {
  return new Promise((resolve) => {
    const token = crypto.getRandomValues(new Uint8Array(24)).reduce((s, b) => s + b.toString(16).padStart(2, '0'), '')
    const opName = op[0]
    const account = (op[1] && (op[1].from || op[1].account || op[1].delegator || op[1].voter || (op[1].required_auths || [])[0] || (op[1].required_posting_auths || [])[0])) || '?'
    const summary = summarize(opName, op[1], account)
    pending.set(token, {
      resolve, reason, summary, opRaw: op, requesterTabId, vaultRev: vaultRevision,
      origin: origin || 'unknown origin', expires: Date.now() + CONFIRM_TTL_MS,
    })
    // URL carries ONLY the token. Op details stay in the worker.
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
    // TTL: never leave an approval outstanding indefinitely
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

// ---- single message router ----
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  ;(async () => {
    try {
      if (!isInternalSender(sender)) throw { code: 'SENDER_REJECTED', message: 'sender is not this extension' }
      const reply = await route(msg, sender)
      sendResponse({ success: true, ...reply })
    } catch (err) {
      sendResponse({
        success: false,
        error: (err && (err.code || err.name)) || 'Error',
        message: String((err && err.message) || err),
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

  // Confirm page fetches its details by token (nothing sensitive in the URL).
  if (type === 'FHL_CONFIRM_DETAILS') {
    const token = confirmTokens.get(sender.tab && sender.tab.windowId)
    const p = token && pending.get(token)
    if (!p) throw { code: 'NO_PENDING', message: 'no pending confirmation for this window' }
    return { reason: p.reason, summary: p.summary, origin: p.origin, opRaw: p.opRaw }
  }

  if (type === 'FHL_CONFIRM_RESULT') {
    const token = confirmTokens.get(sender.tab && sender.tab.windowId)
    const p = token && pending.get(token)
    if (!p) throw { code: 'NO_PENDING', message: 'no pending confirmation for this window' }
    pending.delete(token); confirmTokens.delete(sender.tab.windowId)
    p.resolve({ approved: Boolean(msg.approved), why: msg.approved ? 'approved' : 'denied' })
    return { confirmed: true }
  }

  if (type === 'FHL_OPEN_IMPORT') {
    await chrome.tabs.create({ url: chrome.runtime.getURL('public/import.html'), active: true })
    return { opened: true }
  }

  if (type === 'FHL_STATUS') {
    const s = await getStatus()
    return { state: s.state, reason: s.reason || null, legacy: s.legacy, signerReady, signerError }
  }

  if (type === 'FHL_GET_USER') {
    const s = await getStatus()
    return {
      state: s.state, reason: s.reason || null,
      username: s.keys ? s.keys.username : null,
      hasPosting: Boolean(s.keys && s.keys.posting),
      hasActive: Boolean(s.keys && s.keys.active),
    }
  }

  if (type === 'FHL_IMPORT') {
    assertSigner()
    const { username, posting, active } = msg
    if (!username || !/^[a-z0-9.-]{3,16}$/.test(username)) {
      throw { code: 'BAD_USERNAME', message: 'invalid username' }
    }
    const postingWif = String(posting || '').trim()
    const activeWif = String(active || '').trim()
    if (!isWellFormedWif(postingWif)) throw { code: 'BAD_POSTING_KEY', message: 'posting key is not a well-formed WIF' }
    if (activeWif && !isWellFormedWif(activeWif)) throw { code: 'BAD_ACTIVE_KEY', message: 'active key is not a well-formed WIF' }

    // Verify against on-chain authorities BEFORE any write. Refuses owner/memo/wrong account/ambiguous.
    const postingRole = await verifyKeyRole(username, postingWif)
    if (postingRole !== 'posting') {
      throw { code: 'ROLE_MISMATCH', message: `the first key is the account's ${postingRole} key, not posting` }
    }
    if (activeWif) {
      const activeRole = await verifyKeyRole(username, activeWif)
      if (activeRole !== 'active') {
        throw { code: 'ROLE_MISMATCH', message: `the second key is the account's ${activeRole} key, not active` }
      }
    }
    // A prior readable vault is preserved until the replacement verifies (saveKeys verifies in-line).
    await saveKeys({ username, posting: postingWif, active: activeWif || null })
    bumpRevision(); cancelPending('keys replaced')
    return { saved: true, username, activeSaved: Boolean(activeWif) }
  }

  if (type === 'FHL_RESET_VAULT') {
    // Explicit recovery: wipes IndexedDB + legacy chrome.storage entries.
    await clearKeys()
    bumpRevision(); cancelPending('vault reset')
    return { cleared: true }
  }

  // ---- signing (from the content-script relay) ----
  if (type === 'FHL_SIGN_BUFFER') {
    assertSigner()
    const { username, message, authority } = msg
    const role = authority === 'active' ? 'active' : authority === 'posting' ? 'posting' : null
    if (!role) throw { code: 'BAD_ROLE', message: `unsupported key role "${authority}"` }
    const keys = await loadKeys()
    if (keys.username !== username) throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${username}` }
    if (role === 'active' && !keys.active) throw { code: 'MISSING_KEY', message: 'the active key is not imported' }

    if (role === 'active') {
      // Opaque bytes under the spend key: require an origin-labelled approval.
      const origin = sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : 'unknown origin'
      const d = await askConfirm({ 0: 'signBuffer(active)', 1: { message: String(message).slice(0, 300) } },
        `sign an arbitrary message with your ACTIVE key`, sender.tab && sender.tab.id, origin)
      if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
    }
    const fresh = await loadKeys()
    const signature = await signBufferHex(message, role === 'active' ? fresh.active : fresh.posting)
    return { signature, username: fresh.username }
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
    if (authority === 'unknown') {
      throw { code: 'UNKNOWN_AUTHORITY', message: `cannot establish which key "${opName}" needs — refusing` }
    }
    const keys = await loadKeys()
    if (username && keys.username !== username) throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${username}` }
    if (!keys[authority]) throw { code: 'MISSING_KEY', message: `this op needs the ${authority} key, which is not imported` }

    const decision = classify(opName, opData, authority)
    if (decision.prompt) {
      const origin = sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : 'unknown origin'
      const d = await askConfirm(op, decision.reason, sender.tab && sender.tab.id, origin)
      if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
      if (d.vaultRev !== undefined && d.vaultRev !== vaultRevision) {
        throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open — request cancelled' }
      }
    }
    // Fetch the key only now, after approval, so a revoke/replace during the prompt fails closed.
    const fresh = await loadKeys()
    if (!fresh[authority]) throw { code: 'MISSING_KEY', message: 'keys changed during approval' }
    const result = await signBroadcast(op, fresh[authority])
    return { result }
  }

  throw { code: 'UNKNOWN_TYPE', message: `unknown message type: ${type}` }
}
