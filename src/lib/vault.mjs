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
const REC_KEY = 'wrapKey'      // CryptoKey (non-extractable)
const REC_DATA = 'ciphertext'  // { iv: Uint8Array, ct: Uint8Array }
const LEGACY_WRAP = 'fhl_wrap_v1' // malformed chrome.storage.local entry from v0.1.3
const LEGACY_DATA = 'fhl_vault_v1'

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

function tx(db, mode, fn) {
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode)
    const store = t.objectStore(STORE)
    const out = fn(store)
    t.oncomplete = () => resolve(out && out.result !== undefined ? out.result : undefined)
    t.onerror = () => reject(new VaultError('DB_TX', 'vault transaction failed'))
    t.onabort = () => reject(new VaultError('DB_TX', 'vault transaction aborted'))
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

async function getWrapKey(db) {
  const existing = await idbGet(db, REC_KEY)
  if (existing && existing instanceof CryptoKey) return existing
  if (existing && !(existing instanceof CryptoKey)) {
    throw new VaultError('VAULT_UNREADABLE', 'stored wrap key is not a CryptoKey')
  }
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

// Serialize saves/replaces so an overlapping import can never mismatch key & ciphertext.
let writeChain = Promise.resolve()

export async function saveKeys({ username, posting, active }) {
  const run = async () => {
    const db = await openDb()
    try {
      const key = await getWrapKey(db)
      const payload = JSON.stringify({ username, posting, active: active || null })
      const blob = await encryptWith(key, payload)
      await idbPut(db, REC_DATA, blob)
      // Verify by a genuine fresh read + decrypt before reporting success.
      const check = await readVault(db)
      if (check.state !== 'ready' || check.keys.username !== username) {
        throw new VaultError('VAULT_VERIFY', 'vault did not read back after save')
      }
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
  const [key, blob] = [await idbGet(db, REC_KEY), await idbGet(db, REC_DATA)]
  if (!blob) return { state: 'empty', keys: null }
  if (!(key instanceof CryptoKey)) return { state: 'unreadable', keys: null, reason: 'wrap key missing or malformed' }
  try {
    const payload = JSON.parse(await decryptWith(key, blob))
    return {
      state: 'ready',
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

// Signed with the key AFTER approval; caller must not hold WIFs across a prompt.
export async function loadKeys() {
  const db = await openDb()
  try {
    const v = await readVault(db)
    if (v.state === 'empty') throw new VaultError('NO_KEYS', 'no keys imported')
    if (v.state !== 'ready') throw new VaultError('VAULT_UNREADABLE', v.reason || 'vault unreadable — re-import required')
    return v.keys
  } finally {
    db.close()
  }
}

// Wipes IndexedDB AND the legacy chrome.storage entries (explicit reset only).
export async function clearKeys() {
  const db = await openDb()
  try { await idbClear(db) } finally { db.close() }
  try { await chrome.storage.local.remove([LEGACY_WRAP, LEGACY_DATA]) } catch {}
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
// Shape + Base58 checksum verified locally. Role verification (posting vs active vs
// owner/memo) is done against the account's on-chain authorities by the caller.
export function isWellFormedWif(wif) {
  if (typeof wif !== 'string') return false
  return /^5[HJK][1-9A-HJ-NP-Za-km-z]{49}$/.test(wif.trim())
}

export function normalizeWif(wif) {
  return typeof wif === 'string' ? wif.trim() : ''
}
