// Fire Hive Login — MV3 service worker: the signing engine.
// Keys never leave this context. Content scripts relay requests; responses are signatures.

import { classify, isAuthorityChange, requiredAuthority } from '../lib/policy.mjs'
import { loadKeys, saveKeys, hasKeys, clearKeys, isWellFormedWif } from '../lib/vault.mjs'

// hive-tx ships a prebuilt browser bundle exposing the `hiveTx` global (same artifact
// Hive Keychain uses). Loaded via importScripts in the service worker; referenced as a
// global. Not imported as an ESM module — its Node-flavored source pulls in node builtins.
/* global hiveTx */
const HIVE_CHAIN_ID = 'beeab0d0000000000000000000000000000000000000000000000000000000000'
const RPC_NODES = ['https://api.hive.blog', 'https://api.deathwing.me', 'https://hive-api.arcange.eu']

function getTx() {
  if (typeof hiveTx === 'undefined') throw { code: 'TX_LIB_MISSING', message: 'hive-tx library not loaded' }
  return hiveTx
}

async function signBroadcast(op, wif) {
  const tx = getTx()
  const trx = new tx.Transaction()
  await trx.create([op])
  await trx.sign(wif, RPC_NODES[0])
  return trx.broadcast(RPC_NODES[0])
}

async function signBuffer(message, wif) {
  const tx = getTx()
  return tx.signMessage(message, wif)
}

const pendingConfirm = new Map()

// Load the hive-tx browser bundle into the service worker global scope.
// (Service workers support importScripts even with type: module.)
try {
  importScripts(chrome.runtime.getURL('vendor/hive-tx.min.js'))
} catch (e) {
  console.error('[fhl] failed to load hive-tx', e)
}

function askConfirm(op, reason) {
  return new Promise((resolve) => {
    const url = chrome.runtime.getURL('public/confirm.html')
      + '?reason=' + encodeURIComponent(reason)
      + '&op=' + encodeURIComponent(JSON.stringify(op))
    chrome.windows.create({ url, type: 'popup', width: 440, height: 320, focused: true }, (win) => {
      const id = win.id
      const onRemoved = (removedId) => {
        if (removedId !== id) return
        chrome.windows.onRemoved.removeListener(onRemoved)
        if (pendingConfirm.has(id)) {
          pendingConfirm.delete(id)
          resolve(false)
        }
      }
      chrome.windows.onRemoved.addListener(onRemoved)
      pendingConfirm.set(id, (approved) => {
        chrome.windows.onRemoved.removeListener(onRemoved)
        pendingConfirm.delete(id)
        try { chrome.windows.remove(id) } catch {}
        resolve(Boolean(approved))
      })
    })
  })
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === 'FHL_CONFIRM_RESULT') {
    const cb = pendingConfirm.get(msg.windowId)
    if (cb) cb(Boolean(msg.approved))
    return false
  }

  ;(async () => {
    try {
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

async function route(msg, sender) {
  const type = msg && msg.type

  if (type === 'FHL_HAS_KEYS') {
    return { hasKeys: await hasKeys() }
  }

  if (type === 'FHL_GET_USER') {
    const k = await loadKeys()
    return {
      username: (k && k.username) || null,
      hasPosting: Boolean(k && k.posting),
      hasActive: Boolean(k && k.active),
    }
  }

  if (type === 'FHL_IMPORT') {
    const { username, posting, active } = msg
    if (!username || !/^[a-z0-9.-]{3,16}$/.test(username)) {
      throw { code: 'BAD_USERNAME', message: 'invalid username' }
    }
    if (!isWellFormedWif(posting)) {
      throw { code: 'BAD_POSTING_KEY', message: 'posting key is not a well-formed WIF' }
    }
    const activeWif = active ? String(active).trim() : ''
    if (activeWif && !isWellFormedWif(activeWif)) {
      throw { code: 'BAD_ACTIVE_KEY', message: 'active key is not a well-formed WIF' }
    }
    await saveKeys({ username, posting: posting.trim(), active: activeWif || null })
    return { saved: true }
  }

  if (type === 'FHL_CLEAR') {
    await clearKeys()
    return { cleared: true }
  }

  // Open the key-management screen as a NORMAL TAB (not a popup window) so it can
  // never be dismissed by focus loss. Opened from the worker so it survives the
  // toolbar popup closing.
  if (type === 'FHL_OPEN_IMPORT') {
    await chrome.tabs.create({ url: chrome.runtime.getURL('public/import.html'), active: true })
    return { opened: true }
  }

  // Give the page a way to learn which window it is in (for confirm.js).
  if (type === 'FHL_GET_WINDOW_ID') {
    return { windowId: sender && sender.tab ? sender.tab.windowId : null }
  }

  if (type === 'FHL_SIGN_BUFFER') {
    const { message, authority } = msg
    const keys = await loadKeys()
    if (!keys) throw { code: 'NO_KEYS', message: 'no keys imported' }
    const role = authority === 'active' ? 'active' : 'posting'
    const wif = keys[role]
    if (!wif) throw { code: 'MISSING_KEY', message: `the ${role} key is not imported` }
    const signature = await signBuffer(String(message || ''), wif)
    return { signature, username: keys.username }
  }

  if (type === 'FHL_SIGN') {
    const { op } = msg
    if (!Array.isArray(op) || op.length !== 2 || typeof op[0] !== 'string' || !op[1]) {
      throw { code: 'BAD_OP', message: 'op must be [name, data]' }
    }
    const opName = op[0]
    const opData = op[1]

    if (isAuthorityChange(opName, opData)) {
      throw { code: 'BLOCKED_AUTHORITY_CHANGE', message: 'Fire Hive Login never signs authority changes — use your owner key from KeePassXC' }
    }

    const authority = requiredAuthority(opName, opData)
    const keys = await loadKeys()
    if (!keys) throw { code: 'NO_KEYS', message: 'no keys imported' }
    const wif = authority === 'active' ? keys.active : keys.posting
    if (!wif) throw { code: 'MISSING_KEY', message: `this op needs the ${authority} key, which is not imported` }

    const decision = classify(opName, opData, authority)
    if (decision.prompt) {
      const approved = await askConfirm(op, decision.reason)
      if (!approved) throw { code: 'USER_DENIED', message: 'user denied the operation' }
    }

    const result = await signBroadcast(op, wif)
    return { result }
  }

  throw { code: 'UNKNOWN_TYPE', message: `unknown message type: ${type}` }
}
