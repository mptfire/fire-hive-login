// Fire Hive Login — isolated-world content script.
// Speaks the REAL Hive Keychain wire protocol (hive_keychain.js, MIT, upstream):
//   page → CustomEvent('swHandshake_hive') / CustomEvent('swRequest_hive', {detail})
//   us   → window.postMessage({type:'hive_keychain_handshake' | 'hive_keychain_response'})
// Never sees key material.
// Both hive_keychain.js (world: MAIN) and this script (world: ISOLATED) are registered in
// manifest.json at document_start; we relay ONLY if our provider claimed window.hive_keychain.
;(() => {
  let ownsProvider = Boolean(document.documentElement && document.documentElement.getAttribute('data-fhl-provider') === '1')
  document.addEventListener('fhlProviderReady', () => { ownsProvider = true }, { once: true })
  const isOwner = () => ownsProvider || Boolean(document.documentElement && document.documentElement.getAttribute('data-fhl-provider') === '1')

  document.addEventListener('swHandshake_hive', () => {
    if (!isOwner()) return
    window.postMessage({ type: 'hive_keychain_handshake' }, window.location.origin)
  })

  // Keychain amounts arrive like "1.234" with currency "HIVE"/"HBD" → Hive asset string "1.234 HIVE".
  function normalizeAmount(amount, currency) {
    const n = Number(amount)
    if (!Number.isFinite(n) || n < 0) return null
    const sym = String(currency || 'HIVE').trim().toUpperCase()
    if (sym !== 'HIVE' && sym !== 'HBD') return null
    return `${n.toFixed(3)} ${sym}`
  }

  // Convert a Keychain request (detail) into { op, hpAmount } or { error, message }.
  function buildOp(req) {
    const u = req.username || null
    switch (req.type) {
      case 'vote':
        return { op: ['vote', { voter: u, author: req.author, permlink: req.permlink, weight: Number(req.weight) }] }
      case 'post':
        if (req.comment_options && String(req.comment_options).trim() !== '') {
          return { error: 'unsupported', message: 'Fire Hive Login does not support comment_options yet.' }
        }
        return {
          op: ['comment', {
            parent_author: req.parent_username || req.parent_author || '',
            parent_permlink: req.parent_perm || '',
            author: u,
            permlink: req.permlink,
            title: req.title || '',
            body: req.body || '',
            json_metadata: typeof req.json_metadata === 'string' ? req.json_metadata : JSON.stringify(req.json_metadata || {}),
          }],
        }
      case 'custom': {
        // Upstream hive_keychain.js requestCustomJson puts the role in `req.method` ('Posting'|'Active').
        const rawRole = req.method || req.key || 'Posting'
        const role = String(rawRole).toLowerCase()
        if (role !== 'posting' && role !== 'active') {
          return { error: 'unsupported', message: `Key role "${rawRole}" is not supported (Posting/Active only).` }
        }
        const active = role === 'active'
        return {
          op: ['custom_json', {
            id: req.id,
            required_auths: active ? [u] : [],
            required_posting_auths: active ? [] : [u],
            json: typeof req.json === 'string' ? req.json : JSON.stringify(req.json),
          }],
        }
      }
      case 'transfer': {
        if (typeof req.memo === 'string' && req.memo.startsWith('#')) {
          return { error: 'unsupported', message: 'Encrypted memos (#...) are not supported — Fire Hive Login does not hold memo keys.' }
        }
        const amt = normalizeAmount(req.amount, req.currency)
        if (!amt || Number(req.amount) <= 0) return { error: 'invalid_amount', message: 'Invalid transfer amount or currency.' }
        return { op: ['transfer', { from: u, to: req.to, amount: amt, memo: req.memo || '' }] }
      }
      case 'delegation': {
        const unit = String(req.unit || 'HP').toUpperCase()
        const n = Number(req.amount)
        if (!Number.isFinite(n) || n < 0) return { error: 'invalid_amount', message: 'Invalid delegation amount.' }
        if (unit === 'VESTS') {
          return { op: ['delegate_vesting_shares', { delegator: u, delegatee: req.delegatee, vesting_shares: `${n.toFixed(6)} VESTS` }] }
        }
        if (unit === 'HP') {
          return { op: ['delegate_vesting_shares', { delegator: u, delegatee: req.delegatee, vesting_shares: '0.000000 VESTS' }], hpAmount: n }
        }
        return { error: 'unsupported', message: `Unsupported delegation unit "${req.unit}".` }
      }
      case 'proxy':
        return { op: ['account_witness_proxy', { account: u, proxy: req.proxy || '' }] }
      case 'witnessVote':
        return { op: ['account_witness_vote', { account: u, witness: req.witness, approve: Boolean(req.vote) }] }
      case 'savings': {
        const opName = req.operation === 'deposit' || req.to_savings === true
          ? 'transfer_to_savings'
          : (req.operation === 'withdraw' || req.to_savings === false ? 'transfer_from_savings' : null)
        if (!opName) return { error: 'invalid_request', message: 'Invalid savings operation (expected deposit or withdraw).' }
        if (typeof req.memo === 'string' && req.memo.startsWith('#')) {
          return { error: 'unsupported', message: 'Encrypted memos (#...) are not supported — Fire Hive Login does not hold memo keys.' }
        }
        const amt = normalizeAmount(req.amount, req.currency)
        if (!amt || Number(req.amount) <= 0) return { error: 'invalid_amount', message: 'Invalid savings amount or currency.' }
        const data = { from: u, to: req.to, amount: amt, memo: req.memo || '' }
        if (opName === 'transfer_from_savings') data.request_id = (Math.floor(Date.now() / 1000) >>> 0)
        return { op: [opName, data] }
      }
      default:
        return { error: 'unsupported', message: `Unsupported request type "${req.type}".` }
    }
  }

  const send = (req, response) => {
    const { request_id, ...reqData } = req
    const data = response.username ? { ...reqData, username: response.username } : reqData
    const payload = {
      success: Boolean(response.success),
      error: response.success ? null : (response.error || 'error'),
      result: response.result ?? null,
      data,
      message: response.message || '',
      request_id,
    }
    if (response.publicKey) payload.publicKey = response.publicKey
    window.postMessage({ type: 'hive_keychain_response', response: payload }, window.location.origin)
  }

  document.addEventListener('swRequest_hive', (ev) => {
    if (!isOwner()) return
    const req = ev.detail
    if (!req || typeof req.request_id === 'undefined') return

    if (req.type === 'decode' || req.type === 'encode' || req.type === 'swap' || req.type === 'convert') {
      send(req, { success: false, error: 'unsupported', result: null, message: `Fire Hive Login does not support "${req.type}".` })
      return
    }

    // Scoped broadcast (v0.3.0): posting-authority operations only. The SECURITY
    // invariant (every op posting-authority, no authority changes, signer must match)
    // is enforced in the worker — this shape check is fast-fail UX only. PeakD bundles
    // comment + comment_options here, so multi-op arrays are the normal case.
    if (req.type === 'broadcast') {
      const ops = req.operations
      if (!Array.isArray(ops) || ops.length === 0 || ops.length > 20) {
        send(req, { success: false, error: 'invalid_request', result: null, message: 'broadcast requires a non-empty operations array (max 20 operations).' })
        return
      }
      for (const op of ops) {
        if (!Array.isArray(op) || op.length !== 2 || typeof op[0] !== 'string' || !op[1] || typeof op[1] !== 'object' || Array.isArray(op[1])) {
          send(req, { success: false, error: 'invalid_request', result: null, message: 'each broadcast operation must be [name, data].' })
          return
        }
      }
      chrome.runtime.sendMessage({ type: 'FHL_BROADCAST_OPS', username: req.username || null, ops }, (res) => {
        if (chrome.runtime && chrome.runtime.lastError) {
          send(req, { success: false, error: 'runtime_error', result: null, message: chrome.runtime.lastError.message })
          return
        }
        if (res && res.success) {
          send(req, { success: true, result: res.result, username: res.username, message: 'Operation completed.' })
        } else {
          send(req, { success: false, error: (res && res.error) || 'error', result: null, message: (res && res.message) || 'Request failed.' })
        }
      })
      return
    }

    // Buffer signing (login challenges): Splinterlands, Peakd etc. use this. Routed to
    // FHL_SIGN_BUFFER with the requested account + normalized role carried through.
    if (req.type === 'signBuffer') {
      const role = String(req.method || 'Posting').toLowerCase()
      if (role !== 'posting' && role !== 'active') {
        send(req, { success: false, error: 'unsupported', result: null, message: `Key role "${req.method}" is not supported (Posting/Active only).` })
        return
      }
      chrome.runtime.sendMessage({ type: 'FHL_SIGN_BUFFER', username: req.username || null, message: req.message, authority: role }, (res) => {
        if (chrome.runtime && chrome.runtime.lastError) {
          send(req, { success: false, error: 'runtime_error', result: null, message: chrome.runtime.lastError.message })
          return
        }
        if (res && res.success) {
          send(req, { success: true, result: res.signature, publicKey: res.publicKey, username: res.username, message: 'Message signed.' })
        } else {
          send(req, { success: false, error: (res && res.error) || 'error', result: null, message: (res && res.message) || 'Signing failed.' })
        }
      })
      return
    }

    if (req.type === 'signTx') {
      const role = String(req.method || 'Posting').toLowerCase()
      if (role !== 'posting' && role !== 'active') {
        send(req, { success: false, error: 'unsupported', result: null, message: `Key role "${req.method}" is not supported (Posting/Active only).` })
        return
      }
      chrome.runtime.sendMessage({ type: 'FHL_SIGN_TX', username: req.username || null, tx: req.tx, authority: role }, (res) => {
        if (chrome.runtime && chrome.runtime.lastError) {
          send(req, { success: false, error: 'runtime_error', result: null, message: chrome.runtime.lastError.message })
          return
        }
        if (res && res.success) {
          send(req, { success: true, result: res.result, username: res.username, message: 'Transaction signed.' })
        } else {
          send(req, { success: false, error: (res && res.error) || 'error', result: null, message: (res && res.message) || 'Signing failed.' })
        }
      })
      return
    }

    const built = buildOp(req)
    if (!built || built.error) {
      send(req, { success: false, error: (built && built.error) || 'unsupported', result: null, message: (built && built.message) || `Unsupported request type "${req.type}".` })
      return
    }

    const msg = { type: 'FHL_SIGN', op: built.op, username: req.username || null }
    if (built.hpAmount !== undefined) msg.hpAmount = built.hpAmount
    chrome.runtime.sendMessage(msg, (res) => {
      if (chrome.runtime && chrome.runtime.lastError) {
        send(req, { success: false, error: 'runtime_error', result: null, message: chrome.runtime.lastError.message })
        return
      }
      if (res && res.success) {
        send(req, { success: true, result: res.result, username: res.username, message: 'Operation completed.' })
      } else {
        send(req, { success: false, error: (res && res.error) || 'error', result: null, message: (res && res.message) || 'Request failed.' })
      }
    })
  })
})()
