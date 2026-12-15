// Fire Hive Login — MV3 service worker: the signing engine.
// Keys never leave this context.

import { classify, isAuthorityChange, requiredAuthority, fillEmptyOpAccount, validateOpSigner } from '../lib/policy.mjs'
import { getStatus, saveKeys, loadKeys, clearKeys, setLoggedOut, isWellFormedWif, verifyWifChecksum, getAllowedOrigins, isOriginAllowed, addAllowedOrigin, removeAllowedOrigin } from '../lib/vault.mjs'
import { signBroadcast, signBroadcastOps, signTransaction, signBuffer, verifyKeyRole, fetchAccountAuthorities, fetchDynamicGlobalProperties } from '../lib/sign.mjs'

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
function isExtensionPage(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false
  const url = sender.tab && sender.tab.url ? sender.tab.url : (sender.url || '')
  return url.startsWith(chrome.runtime.getURL(''))
}
function isConfirmPage(sender) {
  if (!isExtensionPage(sender)) return false
  const url = sender.tab && sender.tab.url ? sender.tab.url : (sender.url || '')
  return url.startsWith(chrome.runtime.getURL('public/confirm.html'))
}
function isContentScript(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false
  return Boolean(sender.tab && sender.tab.id !== undefined && !isExtensionPage(sender))
}
function pageWindowId(sender) { return sender && sender.tab ? sender.tab.windowId : undefined }

// ---- confirmation lifecycle ----
const pending = new Map()       // token -> { resolve, reason, summary, opRaw, requesterTabId, vaultRev, origin, expires, windowId, onRemoved, timer }
const confirmTokens = new Map() // windowId -> token
let vaultRevision = 0
const CONFIRM_TTL_MS = 2 * 60 * 1000

function summarize(opName, opData, account) {
  const d = opData || {}
  switch (opName) {
    case 'signBuffer(active)':
      return { title: 'Sign message (ACTIVE key)', lines: [`Account: @${account}`, `Message: ${d.message || '(empty)'}`] }
    case 'transfer': return { title: 'Transfer', lines: [`From: @${account}`, `To: @${d.to || '?'}`, `Amount: ${d.amount || '?'}`, `Memo: ${d.memo || '—'}`] }
    case 'transfer_to_savings': return { title: 'Move to savings', lines: [`To: @${d.to || account}`, `Amount: ${d.amount || '?'}`] }
    case 'transfer_from_savings': return { title: 'Withdraw from savings', lines: [`To: @${d.to || account}`, `Amount: ${d.amount || '?'}`] }
    case 'withdraw_vesting': return { title: 'Power down', lines: [`Account: @${d.account || account}`, `Amount: ${d.vesting_shares || '?'}`] }
    case 'delegate_vesting_shares': {
      const amt = d._hpLabel ? `${d._hpLabel} (${d.vesting_shares})` : (d.vesting_shares || '?')
      return { title: 'Delegate power', lines: [`From: @${d.delegator || account}`, `To: @${d.delegatee || '?'}`, `Amount: ${amt}`] }
    }
    case 'limit_order_create':
    case 'limit_order_create2': return { title: 'Market order', lines: [`Sell: ${d.amount_to_sell || '?'}`, `Receive: ${d.min_to_receive || '?'}`] }
    case 'account_witness_vote': return { title: 'Witness vote', lines: [`Witness: @${d.witness || '?'}`, `Approve: ${d.approve ? 'yes' : 'no'}`] }
    case 'account_witness_proxy': return { title: 'Set proxy', lines: [`Proxy: @${d.proxy || '(none)'}`] }
    case 'update_proposal_votes': return { title: 'Proposal vote', lines: [`Proposals: ${JSON.stringify(d.proposal_ids || [])}`] }
    case 'custom_json': {
      const id = String(d.id || '')
      const lowerId = id.toLowerCase()
      let parsed = null
      try { parsed = typeof d.json === 'string' ? JSON.parse(d.json) : d.json } catch {}
      if (lowerId === 'ssc-mainnet-hive') {
        let contract = '?', action = '?', payload = {}
        if (Array.isArray(parsed)) {
          if (parsed[0] && typeof parsed[0] === 'object') {
            return { title: `Hive-Engine batch (${parsed.length} ops)`, lines: [`Account: @${account}`] }
          }
          contract = String(parsed[0] || '?'); action = String(parsed[1] || '?'); payload = parsed[2] || {}
        } else if (parsed && parsed.contractName) {
          contract = parsed.contractName; action = parsed.contractAction; payload = parsed.contractPayload || {}
        }
        const qty = payload && (payload.quantity || payload.amount || '?')
        const sym = payload && (payload.symbol || payload.currency || '')
        const to = payload && (payload.to || payload.receiver || '')
        return {
          title: `Hive-Engine: ${contract}.${action}`,
          lines: [`Contract: ${contract}`, `Quantity: ${qty} ${sym}`.trim(), to ? `To: @${to}` : ''].filter(Boolean),
        }
      }
      if (lowerId.startsWith('sm_')) {
        const lines = [`Account: @${account}`]
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          if (parsed.to) lines.push(`To: @${parsed.to}`)
          if (parsed.qty || parsed.amount) lines.push(`Amount: ${parsed.qty || parsed.amount} ${parsed.currency || ''}`.trim())
          if (parsed.price) lines.push(`Price: ${parsed.price} ${parsed.currency || ''}`.trim())
          if (Array.isArray(parsed.items)) lines.push(`Items: ${parsed.items.length}`)
        }
        return { title: `Splinterlands: ${id}`, lines }
      }
      return { title: `Custom JSON: ${id || '?'}`, lines: [`Account: @${account}`] }
    }
    default: return { title: opName, lines: [`Account: @${account}`, '(details below)'] }
  }
}

function summarizeTx(ops, account, verb = 'Sign') {
  if (ops.length === 1) return summarize(ops[0][0], ops[0][1], account)
  return {
    title: `${verb} transaction (${ops.length} operations)`,
    lines: ops.map(([name, data], idx) => `${idx + 1}. ${summarize(name, data, account).title}`),
  }
}

function closeWindowBestEffort(winId) {
  if (typeof winId !== 'number' || !chrome.windows || typeof chrome.windows.remove !== 'function') return
  try {
    chrome.windows.remove(winId, () => { void chrome.runtime.lastError })
  } catch {}
}

function cleanupConfirm(token) {
  const p = pending.get(token)
  if (!p) return null
  pending.delete(token)
  if (p.timer) clearTimeout(p.timer)
  if (p.windowId !== null && confirmTokens.get(p.windowId) === token) {
    confirmTokens.delete(p.windowId)
  }
  if (p.onRemoved && chrome.windows && chrome.windows.onRemoved) {
    try { chrome.windows.onRemoved.removeListener(p.onRemoved) } catch {}
  }
  return p
}

function askConfirm(op, reason, requesterTabId, origin, displayOpData = null, summaryOverride = null, promptMeta = null) {
  return new Promise((resolve) => {
    const token = Array.from(crypto.getRandomValues(new Uint8Array(24))).map(b => b.toString(16).padStart(2, '0')).join('')
    const d = op[1] || {}
    const sd = displayOpData || d
    const account = d.from || d.account || d.delegator || d.voter || (d.required_auths || [])[0] || (d.required_posting_auths || [])[0] || '?'
    const entry = {
      resolve, reason, summary: summaryOverride || summarize(op[0], sd, account), opRaw: op,
      kind: (promptMeta && promptMeta.kind) || 'funds',
      approveLabel: (promptMeta && promptMeta.approveLabel) || 'Approve once',
      requesterTabId, vaultRev: vaultRevision, origin: origin || 'unknown origin',
      expires: Date.now() + CONFIRM_TTL_MS, windowId: null, onRemoved: null, timer: null,
    }
    pending.set(token, entry)
    entry.timer = setTimeout(() => {
      const p = cleanupConfirm(token)
      if (p) {
        closeWindowBestEffort(p.windowId)
        p.resolve({ approved: false, why: 'expired' })
      }
    }, CONFIRM_TTL_MS + 500)

    // Omit `focused` from windows.create (throws schema error in Firefox); focus via update() instead.
    chrome.windows.create({
      url: chrome.runtime.getURL('public/confirm.html') + '?t=' + token,
      type: 'popup', width: 460, height: 440,
    }, (win) => {
      if ((chrome.runtime && chrome.runtime.lastError) || !win || typeof win.id !== 'number') {
        const p = cleanupConfirm(token)
        if (p) p.resolve({ approved: false, why: 'window_failed' })
        return
      }
      try { chrome.windows.update && chrome.windows.update(win.id, { focused: true }, () => { void chrome.runtime.lastError }) } catch {}
      const p = pending.get(token)
      if (!p) { closeWindowBestEffort(win.id); return }
      p.windowId = win.id
      confirmTokens.set(win.id, token)
      p.onRemoved = (removedId) => {
        if (removedId !== win.id) return
        const closed = cleanupConfirm(token)
        if (closed) closed.resolve({ approved: false, why: 'closed' })
      }
      chrome.windows.onRemoved.addListener(p.onRemoved)
    })
  })
}

function cancelPending(why) {
  for (const token of Array.from(pending.keys())) {
    const p = cleanupConfirm(token)
    if (p) {
      closeWindowBestEffort(p.windowId)
      p.resolve({ approved: false, why })
    }
  }
  confirmTokens.clear()
}

function senderOrigin(sender) {
  try {
    const url = sender && sender.tab && sender.tab.url
    if (!url) throw new Error('missing url')
    const u = new URL(url)
    if (u.protocol !== 'https:') throw new Error('non-https')
    return u.origin
  } catch {
    throw { code: 'BAD_ORIGIN', message: 'requests must come from an HTTPS page' }
  }
}

async function ensureOriginConnected(origin, account, requesterTabId, actionDescription) {
  if (await isOriginAllowed(origin)) return true
  const summary = {
    title: 'Connect site',
    lines: [
      `Site: ${origin}`,
      `Account: @${account}`,
      'Allows silent posting ops (logins, votes, posts, dApp actions).',
      'Transfers and active-key ops will still prompt every time.',
    ],
  }
  const d = await askConfirm(
    ['connectSite', { origin, account, action: actionDescription }],
    'First time this site is asking to sign for your account',
    requesterTabId, origin, null, summary,
    { kind: 'connect', approveLabel: 'Allow site' },
  )
  if (!d.approved) throw { code: 'USER_DENIED', message: `user denied site connection (${d.why})` }
  if (d.vaultRev !== vaultRevision) throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open' }
  await addAllowedOrigin(origin)
  return true
}

// ---- public status (one representation for popup + import page) ----
async function publicStatus() {
  const [s, allowedOrigins] = await Promise.all([getStatus(), getAllowedOrigins()])
  return {
    state: s.state, reason: s.reason || null, legacy: s.legacy,
    username: s.keys ? s.keys.username : null,
    hasPosting: Boolean(s.keys && s.keys.posting),
    hasActive: Boolean(s.keys && s.keys.active),
    allowedOrigins,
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

  // ---- confirmation: ONLY from public/confirm.html with valid token + window binding ----
  if (type === 'FHL_CONFIRM_DETAILS' || type === 'FHL_CONFIRM_RESULT') {
    if (!isConfirmPage(sender)) throw { code: 'SENDER_REJECTED', message: 'confirmation must come from confirm page' }
    const token = typeof msg.token === 'string' ? msg.token : ''
    if (!token) throw { code: 'NO_PENDING', message: 'missing confirmation token' }
    const p = pending.get(token)
    if (!p) throw { code: 'NO_PENDING', message: 'no pending confirmation for this token' }
    const winId = pageWindowId(sender)
    if (p.windowId !== null && p.windowId !== winId) throw { code: 'NO_PENDING', message: 'confirmation window mismatch' }
    if (type === 'FHL_CONFIRM_DETAILS') {
      if (p.windowId === null && typeof winId === 'number') {
        p.windowId = winId
        confirmTokens.set(winId, token)
      }
      if (p.expires < Date.now()) {
        cleanupConfirm(token)
        closeWindowBestEffort(winId)
        throw { code: 'NO_PENDING', message: 'confirmation expired' }
      }
      return { reason: p.reason, summary: p.summary, origin: p.origin, opRaw: p.opRaw, kind: p.kind, approveLabel: p.approveLabel, buildId: BUILD_ID, protocol: PROTOCOL }
    }
    if (p.expires < Date.now()) {
      cleanupConfirm(token)
      throw { code: 'NO_PENDING', message: 'confirmation expired' }
    }
    cleanupConfirm(token)
    p.resolve({ approved: Boolean(msg.approved), why: msg.approved ? 'approved' : 'denied', vaultRev: p.vaultRev })
    return { confirmed: true }
  }

  // ---- management: ONLY from our own extension pages ----
  if (isExtensionPage(sender)) {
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
      if (!isWellFormedWif(postingWif) || !(await verifyWifChecksum(postingWif))) {
        throw { code: 'BAD_POSTING_KEY', message: 'posting key is not a valid WIF' }
      }
      if (activeWif && (!isWellFormedWif(activeWif) || !(await verifyWifChecksum(activeWif)))) {
        throw { code: 'BAD_ACTIVE_KEY', message: 'active key is not a valid WIF' }
      }

      // Fetch account authorities once and verify roles + weight thresholds BEFORE any write.
      const acct = await fetchAccountAuthorities(username)
      const postingRole = await verifyKeyRole(username, postingWif, acct)
      if (postingRole !== 'posting') throw { code: 'ROLE_MISMATCH', message: `the first key is the account's ${postingRole} key, not posting` }
      if (activeWif) {
        const activeRole = await verifyKeyRole(username, activeWif, acct)
        if (activeRole !== 'active') throw { code: 'ROLE_MISMATCH', message: `the second key is the account's ${activeRole} key, not active` }
      }
      // saveKeys verifies in-memory and by fresh IDB read+decrypt; failure leaves prior vault intact.
      await saveKeys({ username, posting: postingWif, active: activeWif || null })
      vaultRevision++; cancelPending('keys replaced')
      return { saved: true, username, activeSaved: Boolean(activeWif) }
    }

    if (type === 'FHL_RESET_VAULT') {
      await clearKeys()
      vaultRevision++; cancelPending('vault reset')
      return { cleared: true }
    }

    if (type === 'FHL_LOGOUT') {
      await setLoggedOut(true)
      vaultRevision++; cancelPending('logged out')
      return publicStatus()
    }

    if (type === 'FHL_LOGIN') {
      await setLoggedOut(false)
      return publicStatus()
    }

    if (type === 'FHL_REMOVE_ORIGIN') {
      await removeAllowedOrigin(msg.origin)
      return publicStatus()
    }
  }

  // ---- signing: ONLY from the content script (dApp tab) ----
  if (isContentScript(sender)) {
    if (type === 'FHL_SIGN_BUFFER') {
      assertSigner()
      const origin = senderOrigin(sender)
      const { username, message, authority } = msg
      const role = authority === 'active' ? 'active' : authority === 'posting' ? 'posting' : null
      if (!role) throw { code: 'BAD_ROLE', message: `unsupported key role "${authority}"` }
      const keys = await loadKeys()
      const reqUser = username == null ? '' : String(username).trim()
      if (reqUser && keys.username !== reqUser) {
        throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${reqUser}` }
      }
      if (role === 'active' && !keys.active) throw { code: 'MISSING_KEY', message: 'the active key is not imported' }

      if (role === 'active') {
        const d = await askConfirm(['signBuffer(active)', { account: keys.username, message: String(message).slice(0, 300) }],
          'sign an arbitrary message with your ACTIVE key', sender.tab.id, origin)
        if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
        if (d.vaultRev !== vaultRevision) throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open' }
      } else {
        await ensureOriginConnected(origin, keys.username, sender.tab.id, 'signBuffer(posting)')
      }
      const fresh = await loadKeys()
      if (fresh.username !== keys.username || !fresh[role]) throw { code: 'MISSING_KEY', message: 'keys changed during approval' }
      const { signature, publicKey } = await signBuffer(message, fresh[role])
      return { signature, publicKey, username: fresh.username }
    }

    if (type === 'FHL_SIGN') {
      assertSigner()
      const origin = senderOrigin(sender)
      const { op, username, hpAmount } = msg
      if (!Array.isArray(op) || op.length !== 2 || typeof op[0] !== 'string' || !op[1] || typeof op[1] !== 'object') {
        throw { code: 'BAD_OP', message: 'op must be [name, data]' }
      }
      const opName = op[0]
      let opData = { ...op[1] }
      if (isAuthorityChange(opName, opData)) {
        throw { code: 'BLOCKED_AUTHORITY_CHANGE', message: 'Fire Hive Login never signs authority changes — use your owner key from KeePassXC' }
      }
      const authority = requiredAuthority(opName, opData)
      if (authority === 'unknown') throw { code: 'UNKNOWN_AUTHORITY', message: `cannot establish which key "${opName}" needs — refusing` }
      const keys = await loadKeys()
      const reqUser = username == null ? '' : String(username).trim()
      if (reqUser && keys.username !== reqUser) {
        throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${reqUser}` }
      }
      if (!keys[authority]) throw { code: 'MISSING_KEY', message: `this op needs the ${authority} key, which is not imported` }

      let displayOpData = null
      if (opName === 'delegate_vesting_shares' && hpAmount !== undefined) {
        const hp = Number(hpAmount)
        if (!Number.isFinite(hp) || hp < 0) throw { code: 'BAD_OP', message: 'invalid delegation amount' }
        const props = await fetchDynamicGlobalProperties()
        const totalHive = parseFloat(String(props.total_vesting_fund_hive).split(' ')[0])
        const totalVests = parseFloat(String(props.total_vesting_shares).split(' ')[0])
        if (!Number.isFinite(totalHive) || totalHive <= 0 || !Number.isFinite(totalVests)) {
          throw { code: 'RPC_UNAVAILABLE', message: 'invalid global properties for HP conversion' }
        }
        const vests = ((hp * totalVests) / totalHive).toFixed(6) + ' VESTS'
        opData = { ...opData, vesting_shares: vests }
        displayOpData = { ...opData, _hpLabel: `${hp.toFixed(3)} HP` }
      }

      if (!reqUser) {
        opData = fillEmptyOpAccount(opName, opData, keys.username)
        if (displayOpData) displayOpData = fillEmptyOpAccount(opName, displayOpData, keys.username)
      }
      const signerCheck = validateOpSigner(opName, opData, keys.username)
      if (!signerCheck.ok) throw { code: 'SIGNER_MISMATCH', message: signerCheck.reason }

      const decision = classify(opName, opData, authority, keys.username)
      if (decision.prompt) {
        const d = await askConfirm([opName, opData], decision.reason, sender.tab.id, origin, displayOpData)
        if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
        if (d.vaultRev !== vaultRevision) throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open — request cancelled' }
      } else {
        await ensureOriginConnected(origin, keys.username, sender.tab.id, opName)
      }
      const fresh = await loadKeys()
      if (fresh.username !== keys.username || !fresh[authority]) throw { code: 'MISSING_KEY', message: 'keys changed during approval' }
      const result = await signBroadcast([opName, opData], fresh[authority])
      return { result, username: fresh.username }
    }

    if (type === 'FHL_SIGN_TX') {
      assertSigner()
      const origin = senderOrigin(sender)
      const { tx, username, authority } = msg
      const role = authority === 'active' ? 'active' : authority === 'posting' ? 'posting' : null
      if (!role) throw { code: 'BAD_ROLE', message: `unsupported key role "${authority}"` }
      if (!tx || typeof tx !== 'object' || !Array.isArray(tx.operations) || tx.operations.length === 0) {
        throw { code: 'BAD_OP', message: 'tx must include a non-empty operations array' }
      }
      if (!Number.isFinite(Number(tx.ref_block_num)) || !Number.isFinite(Number(tx.ref_block_prefix)) || !tx.expiration) {
        throw { code: 'BAD_OP', message: 'tx is missing block header or expiration fields' }
      }
      const keys = await loadKeys()
      const reqUser = username == null ? '' : String(username).trim()
      if (reqUser && keys.username !== reqUser) {
        throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${reqUser}` }
      }
      if (!keys[role]) throw { code: 'MISSING_KEY', message: `this tx needs the ${role} key, which is not imported` }

      const normalizedOps = []
      let needsPrompt = false
      let promptReason = ''
      for (const rawOp of tx.operations) {
        if (!Array.isArray(rawOp) || rawOp.length !== 2 || typeof rawOp[0] !== 'string' || !rawOp[1] || typeof rawOp[1] !== 'object') {
          throw { code: 'BAD_OP', message: 'each tx operation must be [name, data]' }
        }
        const opName = rawOp[0]
        let opData = { ...rawOp[1] }
        if (isAuthorityChange(opName, opData)) {
          throw { code: 'BLOCKED_AUTHORITY_CHANGE', message: 'Fire Hive Login never signs authority changes — use your owner key from KeePassXC' }
        }
        const opAuth = requiredAuthority(opName, opData)
        if (opAuth === 'unknown') throw { code: 'UNKNOWN_AUTHORITY', message: `cannot establish which key "${opName}" needs — refusing` }
        if (opAuth === 'active' && role !== 'active') {
          throw { code: 'ROLE_MISMATCH', message: `operation "${opName}" requires active key, not posting` }
        }
        if ((opName === 'transfer' || opName === 'transfer_to_savings' || opName === 'transfer_from_savings')
          && typeof opData.memo === 'string' && opData.memo.startsWith('#')) {
          throw { code: 'UNSUPPORTED', message: 'Encrypted memos (#...) are not supported — Fire Hive Login does not hold memo keys.' }
        }
        if (!reqUser) opData = fillEmptyOpAccount(opName, opData, keys.username)
        const signerCheck = validateOpSigner(opName, opData, keys.username)
        if (!signerCheck.ok) throw { code: 'SIGNER_MISMATCH', message: signerCheck.reason }

        const decision = classify(opName, opData, role, keys.username)
        if (decision.prompt) {
          needsPrompt = true
          if (!promptReason) promptReason = decision.reason
        }
        normalizedOps.push([opName, opData])
      }
      if (role === 'active' && normalizedOps.length > 1) {
        needsPrompt = true
        if (!promptReason) promptReason = `multi-operation active transaction (${normalizedOps.length} ops)`
      }

      if (needsPrompt) {
        const confirmOp = normalizedOps.length === 1
          ? normalizedOps[0]
          : ['signTx', { account: keys.username, operations: normalizedOps }]
        const summary = summarizeTx(normalizedOps, keys.username)
        const d = await askConfirm(confirmOp, promptReason, sender.tab.id, origin, null, summary)
        if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
        if (d.vaultRev !== vaultRevision) throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open — request cancelled' }
      } else {
        await ensureOriginConnected(origin, keys.username, sender.tab.id, 'signTx')
      }
      const fresh = await loadKeys()
      if (fresh.username !== keys.username || !fresh[role]) throw { code: 'MISSING_KEY', message: 'keys changed during approval' }
      const result = signTransaction({ ...tx, operations: normalizedOps }, fresh[role])
      return { result, username: fresh.username }
    }

    // Scoped requestBroadcast (v0.3.0): posting-authority operations ONLY, signed and
    // broadcast as one transaction with the posting key. The per-op invariant is
    // enforced HERE (the worker), never trusted from the page: ops needing the active
    // key are refused with ROLE_MISMATCH so callers use the dedicated per-op methods,
    // authority changes stay hard-blocked, unknown-authority ops are refused, and every
    // signer field must match the vaulted account. Prompt/silent policy is the SAME
    // classify() table used by FHL_SIGN/FHL_SIGN_TX — silent bundles (e.g. PeakD's
    // comment + comment_options) still require a connected origin.
    if (type === 'FHL_BROADCAST_OPS') {
      assertSigner()
      const origin = senderOrigin(sender)
      const { username } = msg
      if (!Array.isArray(msg.ops) || msg.ops.length === 0 || msg.ops.length > 20) {
        throw { code: 'BAD_OP', message: 'ops must be a non-empty array (max 20 operations)' }
      }
      const keys = await loadKeys()
      const reqUser = username == null ? '' : String(username).trim()
      if (reqUser && keys.username !== reqUser) {
        throw { code: 'ACCOUNT_MISMATCH', message: `vault holds @${keys.username}, request is for @${reqUser}` }
      }
      if (!keys.posting) throw { code: 'MISSING_KEY', message: 'broadcast needs the posting key, which is not imported' }

      const normalizedOps = []
      let needsPrompt = false
      let promptReason = ''
      for (const rawOp of msg.ops) {
        if (!Array.isArray(rawOp) || rawOp.length !== 2 || typeof rawOp[0] !== 'string' || !rawOp[1] || typeof rawOp[1] !== 'object' || Array.isArray(rawOp[1])) {
          throw { code: 'BAD_OP', message: 'each op must be [name, data]' }
        }
        const opName = rawOp[0]
        let opData = { ...rawOp[1] }
        if (isAuthorityChange(opName, opData)) {
          throw { code: 'BLOCKED_AUTHORITY_CHANGE', message: 'Fire Hive Login never signs authority changes — use your owner key from KeePassXC' }
        }
        const opAuth = requiredAuthority(opName, opData)
        if (opAuth === 'unknown') throw { code: 'UNKNOWN_AUTHORITY', message: `cannot establish which key "${opName}" needs — refusing` }
        if (opAuth !== 'posting') {
          throw { code: 'ROLE_MISMATCH', message: `broadcast is posting-key only: operation "${opName}" requires the ${opAuth} key` }
        }
        if (!reqUser) opData = fillEmptyOpAccount(opName, opData, keys.username)
        const signerCheck = validateOpSigner(opName, opData, keys.username)
        if (!signerCheck.ok) throw { code: 'SIGNER_MISMATCH', message: signerCheck.reason }
        const decision = classify(opName, opData, 'posting', keys.username)
        if (decision.prompt) {
          needsPrompt = true
          if (!promptReason) promptReason = decision.reason
        }
        normalizedOps.push([opName, opData])
      }

      if (needsPrompt) {
        const confirmOp = normalizedOps.length === 1
          ? normalizedOps[0]
          : ['broadcast', { account: keys.username, operations: normalizedOps }]
        const summary = summarizeTx(normalizedOps, keys.username, 'Broadcast')
        const d = await askConfirm(confirmOp, promptReason, sender.tab.id, origin, null, summary)
        if (!d.approved) throw { code: 'USER_DENIED', message: `user denied the operation (${d.why})` }
        if (d.vaultRev !== vaultRevision) throw { code: 'STALE_REQUEST', message: 'keys changed while the prompt was open — request cancelled' }
      } else {
        await ensureOriginConnected(origin, keys.username, sender.tab.id, 'broadcast (posting ops)')
      }
      const fresh = await loadKeys()
      if (fresh.username !== keys.username || !fresh.posting) throw { code: 'MISSING_KEY', message: 'keys changed during approval' }
      const result = await signBroadcastOps(normalizedOps, fresh.posting)
      return { result, username: fresh.username }
    }
  }

  throw { code: 'SENDER_REJECTED', message: `operation "${type}" is not allowed from this context` }
}
