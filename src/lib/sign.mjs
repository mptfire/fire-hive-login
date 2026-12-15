// Signing layer — wraps the hive-tx bundle with the CORRECT API surface.
//
// Verified against hive-tx 4.3.1 source:
//   Transaction.create(ops) → sync .sign(PrivateKey) → .broadcast() resolves to
//   { error } on JSON-RPC rejection (NOT a throw) — we translate that to a throw.
//   PrivateKey.fromString(wif).sign(32-byte digest) → Signature.customToString()
//   gives the Graphene sig hex ("1f.."/"1g..") that Hive's signBuffer convention uses.
//
// Buffer signing (login challenges) follows the Graphene rule:
//   sig = sign(sha256(buf))  — single SHA-256 over decoded bytes, matching hive-js Signature.signBuffer.

import { verifyWifChecksum } from './vault.mjs'

/* global hiveTx */
export const RPC_NODES = ['https://api.hive.blog', 'https://api.deathwing.me', 'https://api.hive-api.arcange.eu']

export class SignError extends Error {
  constructor(code, message) { super(message); this.code = code }
}

function tx() {
  if (typeof hiveTx === 'undefined') throw new SignError('TX_LIB_MISSING', 'signing library not loaded')
  return hiveTx
}

export function privateKeyFromWif(wif) {
  try {
    return tx().PrivateKey.fromString(wif)
  } catch (e) {
    throw new SignError('BAD_KEY', 'private key could not be parsed')
  }
}

export function publicKeyOf(wif, prefix = 'STM') {
  return privateKeyFromWif(wif).createPublic(prefix).toString()
}

// Returns { signature, publicKey } for a buffer challenge — the Keychain response
// contract includes the derived public key so dApps can verify without a lookup.
export async function signBuffer(message, wif) {
  const pk = privateKeyFromWif(wif)
  const digest = toBuffer(await sha256(challengeBytes(message)))
  return { signature: pk.sign(digest).customToString(), publicKey: pk.createPublic('STM').toString() }
}

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
}

// hive-tx's PrivateKey.sign() requires a Node Buffer (the polyfilled global), not a
// plain Uint8Array. Wrap the WebCrypto digest accordingly.
function toBuffer(u8) {
  if (typeof Buffer !== 'undefined' && Buffer.from) return Buffer.from(u8)
  return u8
}

// Graphene buffer signature: sign sha256(messageBytes) ONCE — the digest the
// hive-js / Keychain verifier expects. (v0.1.4 hashed twice; its signature failed
// the independent verifier — see senior review.)
// Accepts the Keychain serialized-Buffer form {type:'Buffer',data:[…]} and decodes it.
function challengeBytes(message) {
  if (typeof message === 'string') {
    // Keychain's sign-buffer.ts: a JSON body that is a serialized Buffer is decoded.
    try {
      const o = JSON.parse(message, (_k, v) => (v && typeof v === 'object' && v.type === 'Buffer' && Array.isArray(v.data))
        ? Uint8Array.from(v.data) : v)
      if (o instanceof Uint8Array) return o
    } catch { /* not JSON — fall through to UTF-8 */ }
    return new TextEncoder().encode(message)
  }
  if (message && typeof message === 'object' && message.type === 'Buffer' && Array.isArray(message.data)) {
    return Uint8Array.from(message.data)
  }
  return new TextEncoder().encode(String(message ?? ''))
}

export function signTransaction(txObj, wif) {
  const t = tx()
  const pk = privateKeyFromWif(wif)
  const rawExp = txObj.expiration instanceof Date ? txObj.expiration.toISOString() : String(txObj.expiration || '')
  const expiration = rawExp.split('.')[0].replace(/Z$/i, '')
  const normalized = {
    ...txObj,
    extensions: Array.isArray(txObj.extensions) ? txObj.extensions : [],
    expiration,
  }
  const trx = new t.Transaction(normalized)
  return trx.sign(pk)
}

export async function signBroadcast(op, wif) {
  return broadcastOps([op], privateKeyFromWif(wif))
}

// Multi-operation broadcast (scoped requestBroadcast): one signed tx carrying all ops,
// same node failover + error translation as the single-op path.
export async function signBroadcastOps(ops, wif) {
  return broadcastOps(ops, privateKeyFromWif(wif))
}

async function broadcastOps(ops, pk) {
  const t = tx()
  let lastErr
  for (const node of RPC_NODES) {
    try {
      t.config.node = node
      const trx = new t.Transaction()
      await trx.create(ops)
      trx.sign(pk) // sync in hive-tx 4.x
      const res = await trx.broadcast(node)
      if (res && res.error) {
        throw new SignError('BROADCAST_REJECTED', `network rejected the transaction: ${JSON.stringify(res.error).slice(0, 200)}`)
      }
      if (!res || !res.result) {
        throw new SignError('BROADCAST_UNKNOWN', 'broadcast returned no result')
      }
      const txId = res.result.tx_id || trx.txId || null
      return { id: txId, tx_id: txId, status: res.result.status || 'broadcasted' }
    } catch (e) {
      if (e instanceof SignError && e.code === 'BROADCAST_REJECTED') throw e
      lastErr = e
    }
  }
  throw new SignError('RPC_UNAVAILABLE', `could not reach Hive: ${lastErr && lastErr.message}`)
}

async function fetchJsonRpc(method, params) {
  const body = JSON.stringify({ jsonrpc: '2.0', method, params, id: 1 })
  let lastErr
  for (const node of RPC_NODES) {
    try {
      const res = await fetch(node, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body,
        signal: AbortSignal.timeout(8000),
      })
      if (!res.ok) { lastErr = new Error(`HTTP ${res.status}`); continue }
      const j = await res.json()
      if (j.error) { lastErr = new Error(j.error.message || 'rpc error'); continue }
      return j.result
    } catch (e) {
      lastErr = e
    }
  }
  throw new SignError('RPC_UNAVAILABLE', `could not reach Hive: ${lastErr && lastErr.message}`)
}

// ---- account authority verification (public chain data only) ----
export async function fetchAccountAuthorities(username) {
  const result = await fetchJsonRpc('condenser_api.get_accounts', [[username]])
  const acct = result && result[0]
  if (!acct) throw new SignError('ACCOUNT_NOT_FOUND', `account @${username} not found`)
  return acct
}

export async function fetchDynamicGlobalProperties() {
  const props = await fetchJsonRpc('condenser_api.get_dynamic_global_properties', [])
  if (!props || !props.total_vesting_fund_hive || !props.total_vesting_shares) {
    throw new SignError('RPC_UNAVAILABLE', 'dynamic global properties unavailable')
  }
  return props
}

function keyAuthWeights(auth) {
  const out = new Map()
  for (const [pub, weight] of (auth && auth.key_auths) || []) {
    out.set(pub, Number(weight || 0))
  }
  return out
}

// Compare a WIF's derived public key against the account's on-chain authorities.
// Verifies WIF Base58Check first, refuses owner/memo and ambiguous roles, and checks weight_threshold.
export async function verifyKeyRole(username, wif, prefetchedAcct = null) {
  if (!(await verifyWifChecksum(wif))) {
    throw new SignError('BAD_KEY', 'private key checksum is invalid')
  }
  const acct = prefetchedAcct || await fetchAccountAuthorities(username)
  const pub = publicKeyOf(wif, 'STM')
  const ownerAuth = keyAuthWeights(acct.owner)
  const activeAuth = keyAuthWeights(acct.active)
  const postingAuth = keyAuthWeights(acct.posting)
  const roles = {
    owner: ownerAuth.has(pub),
    active: activeAuth.has(pub),
    posting: postingAuth.has(pub),
    memo: acct.memo_key === pub,
  }
  const matched = Object.entries(roles).filter(([, v]) => v).map(([k]) => k)
  if (matched.length === 0) {
    throw new SignError('KEY_NOT_ON_ACCOUNT', 'this key does not belong to @' + username)
  }
  if (roles.owner || roles.memo) {
    throw new SignError('KEY_ROLE_REFUSED', `refusing ${roles.owner ? 'owner' : 'memo'} key — keep it in KeePassXC`)
  }
  if (matched.length > 1) {
    throw new SignError('KEY_ROLE_AMBIGUOUS', `key matches multiple roles (${matched.join(', ')}) — ambiguous, refusing`)
  }
  const role = matched[0]
  const weights = role === 'active' ? activeAuth : postingAuth
  const threshold = Number((acct[role] && acct[role].weight_threshold) || 1)
  if ((weights.get(pub) || 0) < threshold) {
    throw new SignError('UNSUPPORTED_MULTISIG', `${role} key weight does not meet account threshold`)
  }
  return role
}
