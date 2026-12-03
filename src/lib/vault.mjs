// Vault: device-bound encryption for Hive keys. No password.
//
// Storage: extension-origin IndexedDB. CryptoKey objects survive structured clone
// (unlike chrome.storage.local, which is JSON-only and reduced the key to {}).
//
// State model is explicit — callers must distinguish:
//   empty      – nothing ever saved
//   ready      – ciphertext present, wrap key present, decrypt verified
//   unreadable – ciphertext present but cannot be decrypted (key lost / legacy
//                chrome.storage entry) → user must re-import; we never delete it
//                silently, never claim "nothing saved".
//
// v1: no unlock layer. Lock modes are a pluggable future addition.

const DB_NAME = 'fhl-vault'
const DB_VERSION = 1
const STORE = 'vault'
const REC_KEY = 'wrapKey'         // CryptoKey (non-extractable)
const REC_DATA = 'ciphertext'     // { iv: Uint8Array, ct: Uint8Array }
const REC_LOGGED_OUT = 'loggedOut' // boolean: signing paused without wiping keys
const LEGACY_WRAP = 'fhl_wrap_v1' // malformed chrome.storage.local entry from v0.1.3
const LEGACY_DATA = 'fhl_vault_v1'
const ALLOWED_ORIGINS_KEY = 'fhl_allowed_origins_v1'

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

export class VaultError extends Error {
  constructor(code, message) {
    super(message)
    this.code = code
  }
}

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION)
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE)
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(new VaultError('DB_OPEN', 'vault database unavailable'))
  })
}

const idbGet = (db, key) => new Promise((resolve, reject) => {
  const r = db.transaction(STORE, 'readonly').objectStore(STORE).get(key)
  r.onsuccess = () => resolve(r.result)
  r.onerror = () => reject(new VaultError('DB_TX', 'vault read failed'))
})
const idbPut = (db, key, val) => new Promise((resolve, reject) => {
  const t = db.transaction(STORE, 'readwrite')
  t.objectStore(STORE).put(val, key)
  t.oncomplete = () => resolve()
  t.onerror = () => reject(new VaultError('DB_TX', 'vault write failed'))
})
const idbClear = (db) => new Promise((resolve, reject) => {
  const t = db.transaction(STORE, 'readwrite')
  t.objectStore(STORE).clear()
  t.oncomplete = () => resolve()
  t.onerror = () => reject(new VaultError('DB_TX', 'vault clear failed'))
})

const te = () => new TextEncoder()
const td = () => new TextDecoder()

async function getOrCreateWrapKey(db) {
  const existing = await idbGet(db, REC_KEY)
  if (existing && existing instanceof CryptoKey) return existing
  // Either missing or corrupt (non-CryptoKey): replace during deliberate save/re-import.
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  await idbPut(db, REC_KEY, key)
  return key
}

async function encryptWith(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te().encode(plaintext))
  return { iv, ct: new Uint8Array(ct) }
}

async function decryptWith(key, blob) {
  if (!blob || !(blob.iv instanceof Uint8Array) || !(blob.ct instanceof Uint8Array)) {
    throw new VaultError('VAULT_CORRUPT', 'vault payload malformed')
  }
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.iv }, key, blob.ct)
    return td().decode(pt)
  } catch {
    throw new VaultError('VAULT_UNREADABLE', 'vault was encrypted under a key that is no longer available')
  }
}

// Serialize saves and clears so overlapping writes can never mismatch key & ciphertext.
let writeChain = Promise.resolve()

export async function saveKeys({ username, posting, active }) {
  const run = async () => {
    const db = await openDb()
    try {
      const key = await getOrCreateWrapKey(db)
      const payload = JSON.stringify({ username, posting, active: active || null })
      const blob = await encryptWith(key, payload)
      // Verify decryption in-memory before overwriting REC_DATA.
      const memCheck = JSON.parse(await decryptWith(key, blob))
      if (memCheck.username !== username) {
        throw new VaultError('VAULT_VERIFY', 'vault pre-write check failed')
      }
      await idbPut(db, REC_DATA, blob)
      await idbPut(db, REC_LOGGED_OUT, false)
      // Verify by a genuine fresh read + decrypt before reporting success.
      const check = await readVault(db)
      if (check.state !== 'ready' || check.keys.username !== username) {
        throw new VaultError('VAULT_VERIFY', 'vault did not read back after save')
      }
      // Clear any superseded v0.1.3 chrome.storage.local entries after verified save.
      try { await chrome.storage.local.remove([LEGACY_WRAP, LEGACY_DATA]) } catch {}
      return true
    } finally {
      db.close()
    }
  }
  const p = writeChain.then(run, run)
  writeChain = p.catch(() => {})
  return p
}

async function readVault(db) {
  const [key, blob, loggedOut] = [
    await idbGet(db, REC_KEY),
    await idbGet(db, REC_DATA),
    await idbGet(db, REC_LOGGED_OUT),
  ]
  if (!blob) return { state: 'empty', keys: null }
  if (!(key instanceof CryptoKey)) return { state: 'unreadable', keys: null, reason: 'wrap key missing or malformed' }
  try {
    const payload = JSON.parse(await decryptWith(key, blob))
    return {
      state: loggedOut === true ? 'logged_out' : 'ready',
      keys: { username: payload.username, posting: payload.posting, active: payload.active || null },
    }
  } catch (e) {
    return { state: 'unreadable', keys: null, reason: e.message }
  }
}

export async function getStatus() {
  const db = await openDb()
  try {
    const v = await readVault(db)
    const legacy = await hasLegacyEntries()
    return { ...v, legacy }
  } finally {
    db.close()
  }
}

export async function setLoggedOut(flag) {
  const run = async () => {
    const db = await openDb()
    try {
      const v = await readVault(db)
      if (v.state === 'empty') throw new VaultError('NO_KEYS', 'no keys imported')
      if (v.state === 'unreadable') throw new VaultError('VAULT_UNREADABLE', v.reason || 'vault unreadable — re-import required')
      await idbPut(db, REC_LOGGED_OUT, Boolean(flag))
      return true
    } finally {
      db.close()
    }
  }
  const p = writeChain.then(run, run)
  writeChain = p.catch(() => {})
  return p
}

// Signed with the key AFTER approval; caller must not hold WIFs across a prompt.
export async function loadKeys() {
  const db = await openDb()
  try {
    const [blob, loggedOut] = [await idbGet(db, REC_DATA), await idbGet(db, REC_LOGGED_OUT)]
    if (!blob) throw new VaultError('NO_KEYS', 'no keys imported')
    if (loggedOut === true) {
      throw new VaultError('LOGGED_OUT', 'Fire Hive Login is logged out — open the extension popup to log back in')
    }
    const v = await readVault(db)
    if (v.state === 'empty') throw new VaultError('NO_KEYS', 'no keys imported')
    if (v.state !== 'ready') throw new VaultError('VAULT_UNREADABLE', v.reason || 'vault unreadable — re-import required')
    return v.keys
  } finally {
    db.close()
  }
}

// Wipes IndexedDB, legacy entries, AND connected site allowlist (explicit reset only).
export async function clearKeys() {
  const run = async () => {
    const db = await openDb()
    try { await idbClear(db) } finally { db.close() }
    try { await chrome.storage.local.remove([LEGACY_WRAP, LEGACY_DATA, ALLOWED_ORIGINS_KEY]) } catch {}
  }
  const p = writeChain.then(run, run)
  writeChain = p.catch(() => {})
  return p
}

export function normalizeOrigin(raw) {
  if (typeof raw !== 'string') return null
  try {
    const u = new URL(raw)
    return u.protocol === 'https:' ? u.origin : null
  } catch { return null }
}

export async function getAllowedOrigins() {
  try {
    const s = await chrome.storage.local.get([ALLOWED_ORIGINS_KEY])
    const raw = Array.isArray(s[ALLOWED_ORIGINS_KEY]) ? s[ALLOWED_ORIGINS_KEY] : []
    const uniq = new Set()
    for (const item of raw) {
      const o = normalizeOrigin(item)
      if (o) uniq.add(o)
    }
    return Array.from(uniq).sort()
  } catch { return [] }
}

export async function isOriginAllowed(origin) {
  const norm = normalizeOrigin(origin)
  if (!norm) return false
  const list = await getAllowedOrigins()
  return list.includes(norm)
}

export async function addAllowedOrigin(origin) {
  const norm = normalizeOrigin(origin)
  if (!norm) throw new VaultError('BAD_ORIGIN', 'only valid HTTPS origins can be connected')
  const run = async () => {
    const list = await getAllowedOrigins()
    if (!list.includes(norm)) {
      list.push(norm)
      list.sort()
      await chrome.storage.local.set({ [ALLOWED_ORIGINS_KEY]: list })
    }
    return list
  }
  const p = writeChain.then(run, run)
  writeChain = p.catch(() => {})
  return p
}

export async function removeAllowedOrigin(origin) {
  const norm = normalizeOrigin(origin)
  const run = async () => {
    const list = await getAllowedOrigins()
    const next = norm ? list.filter((o) => o !== norm) : list
    await chrome.storage.local.set({ [ALLOWED_ORIGINS_KEY]: next })
    return next
  }
  const p = writeChain.then(run, run)
  writeChain = p.catch(() => {})
  return p
}

export async function hasLegacyEntries() {
  // Distinguish an orphaned legacy WRAP-KEY marker (harmless, no secrets) from real
  // legacy CIPHERTEXT (unreadable without its lost key; needs deliberate re-import).
  try {
    const s = await chrome.storage.local.get([LEGACY_WRAP, LEGACY_DATA])
    return { marker: Boolean(s[LEGACY_WRAP]), ciphertext: Boolean(s[LEGACY_DATA]) }
  } catch { return { marker: false, ciphertext: false } }
}

// ---- Hive WIF handling ----
// Shape-only check (51-char Base58 starting with 5H/5J/5K). Base58Check checksum is
// verified by verifyWifChecksum(), and on-chain role verification is done in sign.mjs.
export function isWellFormedWif(wif) {
  if (typeof wif !== 'string') return false
  return /^5[HJK][1-9A-HJ-NP-Za-km-z]{49}$/.test(wif.trim())
}

export function normalizeWif(wif) {
  return typeof wif === 'string' ? wif.trim() : ''
}

function decodeBase58(str) {
  let num = 0n
  for (const ch of str) {
    const idx = BASE58_ALPHABET.indexOf(ch)
    if (idx < 0) return null
    num = num * 58n + BigInt(idx)
  }
  const hex = num === 0n ? '' : num.toString(16)
  const paddedHex = hex.length % 2 ? '0' + hex : hex
  const rawLen = paddedHex.length / 2
  let zeros = 0
  while (zeros < str.length && str[zeros] === '1') zeros++
  const out = new Uint8Array(zeros + rawLen)
  for (let i = 0; i < rawLen; i++) {
    out[zeros + i] = parseInt(paddedHex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

// Verifies Hive WIF shape, 0x80 network prefix, 37-byte length, and double-SHA256 Base58Check.
export async function verifyWifChecksum(wif) {
  if (!isWellFormedWif(wif)) return false
  const bytes = decodeBase58(wif.trim())
  if (!bytes || bytes.length !== 37 || bytes[0] !== 0x80) return false
  const payload = bytes.subarray(0, 33)
  const h1 = await crypto.subtle.digest('SHA-256', payload)
  const h2 = new Uint8Array(await crypto.subtle.digest('SHA-256', h1))
  return bytes[33] === h2[0] && bytes[34] === h2[1] && bytes[35] === h2[2] && bytes[36] === h2[3]
}
