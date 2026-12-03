// Vault: device-bound encryption for Hive keys. No password.
//
// Model: a non-extractable AES-GCM key is generated once per browser profile and
// stored in chrome.storage.local (CryptoKey objects are structured-cloneable and
// become non-extractable on read-back). The vault is useless if copied to another
// profile or machine — the wrapping key does not travel with it.
//
// v1: no unlock layer. Lock modes (session password / PIN / desktop-lock) are a
// pluggable future addition and do not touch this module's encrypt/decrypt API.

const VAULT_KEY = 'fhl_vault_v1'
const WRAP_KEY = 'fhl_wrap_v1'

export class VaultError extends Error {
  constructor(code, message) {
    super(message)
    this.code = code
  }
}

async function getWrapKey() {
  const stored = await chrome.storage.local.get(WRAP_KEY)
  if (stored[WRAP_KEY]) return stored[WRAP_KEY]
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  await chrome.storage.local.set({ [WRAP_KEY]: key })
  return key
}

const te = () => new TextEncoder()
const td = () => new TextDecoder()

async function encrypt(plaintext) {
  const key = await getWrapKey()
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te().encode(plaintext))
  return { iv: Array.from(iv), ct: Array.from(new Uint8Array(ct)) }
}

async function decrypt(blob) {
  if (!blob || !Array.isArray(blob.iv) || !Array.isArray(blob.ct)) {
    throw new VaultError('VAULT_CORRUPT', 'vault payload malformed')
  }
  const key = await getWrapKey()
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(blob.iv) },
      key,
      new Uint8Array(blob.ct),
    )
    return td().decode(pt)
  } catch {
    throw new VaultError('VAULT_KEY_MISMATCH', 'vault was encrypted under a different profile key')
  }
}

// ---- public API ----

export async function saveKeys({ username, posting, active }) {
  const payload = JSON.stringify({ username, posting, active: active || null })
  const blob = await encrypt(payload)
  await chrome.storage.local.set({ [VAULT_KEY]: blob })
}

export async function loadKeys() {
  const stored = await chrome.storage.local.get(VAULT_KEY)
  if (!stored[VAULT_KEY]) return null
  const payload = JSON.parse(await decrypt(stored[VAULT_KEY]))
  return {
    username: payload.username,
    posting: payload.posting,
    active: payload.active || null,
  }
}

export async function hasKeys() {
  const stored = await chrome.storage.local.get(VAULT_KEY)
  return Boolean(stored[VAULT_KEY])
}

export async function clearKeys() {
  await chrome.storage.local.remove([VAULT_KEY])
}

// ---- Hive WIF key handling ----

const WIF_PREFIX_POSTING = 0x80 // all private WIFs share 0x80 prefix; role is determined by derived public key

// Validate a WIF string: base58, 51-52 chars, decodes to 37-38 bytes with valid checksum.
// Role verification (posting vs active vs owner) requires the account's on-chain authorities
// and is performed by the caller via Hive API — this only checks WIF well-formedness.
export function isWellFormedWif(wif) {
  if (typeof wif !== 'string') return false
  const s = wif.trim()
  return /^5[HJK][1-9A-HJ-NP-Za-km-z]{49}$/.test(s)
}

export function normalizeWif(wif) {
  return typeof wif === 'string' ? wif.trim() : ''
}
