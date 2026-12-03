// Fire Hive Login — isolated-world content script.
// Speaks the REAL Hive Keychain wire protocol (hive_keychain.js, MIT, upstream):
//   page → CustomEvent('swHandshake_hive') / CustomEvent('swRequest_hive', {detail})
//   us   → window.postMessage({type:'hive_keychain_handshake' | 'hive_keychain_response'})
// Never sees key material.
;(() => {
  // Inject the Keychain wire bridge only if no provider is installed (never overwrite).
  // Our handshake/request listeners below work regardless, because they listen for the
  // events the bridge dispatches.
  const s = document.createElement('script')
  s.src = chrome.runtime.getURL('content/hive_keychain.js')
  s.onload = () => s.remove()
  ;(document.head || document.documentElement).appendChild(s)

  document.addEventListener('swHandshake_hive', () => {
    window.postMessage({ type: 'hive_keychain_handshake' }, window.location.origin)
  })

  // Convert a Keychain request (detail) into a concrete Hive operation.
  function buildOp(req) {
    const u = req.username
    switch (req.type) {
      case 'vote':
        return ['vote', { voter: u, author: req.author, permlink: req.permlink, weight: Number(req.weight) }]
      case 'post':
        return ['comment', {
          parent_author: req.parent_author || '', parent_permlink: req.parent_perm || '',
          author: u, permlink: req.permlink, title: req.title || '', body: req.body || '',
          json_metadata: typeof req.json_metadata === 'string' ? req.json_metadata : JSON.stringify(req.json_metadata || {}),
        }]
      case 'custom': {
        // Upstream requestCustomJson(account, id, key, json, display_msg, cb, rpc) → the
        // request object carries the role in `key` ('Posting'|'Active'). (v0.1.4 wrongly
        // read `method`, which is only set for signBuffer.)
        const role = String(req.key || req.method || 'Posting').toLowerCase()
        const active = role === 'active'
        return ['custom_json', {
          id: req.id,
          required_auths: active ? [u] : [],
          required_posting_auths: active ? [] : [u],
          json: typeof req.json === 'string' ? req.json : JSON.stringify(req.json),
        }]
      }
      case 'transfer':
        return ['transfer', { from: u, to: req.to, amount: normalizeAmount(req.amount, req.currency), memo: req.memo || '' }]
      case 'delegation':
        return ['delegate_vesting_shares', { delegator: u, delegatee: req.delegatee, vesting_shares: req.vesting_shares }]
      case 'proxy':
        return ['account_witness_proxy', { account: u, proxy: req.proxy || '' }]
      case 'savings':
        return [req.to_savings ? 'transfer_to_savings' : 'transfer_from_savings',
          { from: u, to: req.to, amount: normalizeAmount(req.amount, req.currency), memo: req.memo || '' }]
      default:
        return null // unsupported by Fire Hive Login (encode/decode/swap/broadcast/…) → explicit failure
    }
  }

  // Keychain amounts arrive like "1.234" with currency "HIVE"/"HBD" → Hive asset string "1.234 HIVE".
  function normalizeAmount(amount, currency) {
    const n = Number(amount)
    const sym = (currency || 'HIVE').toUpperCase()
    return `${n.toFixed(3)} ${sym}`
  }

  const send = (req, response) => {
    window.postMessage({ type: 'hive_keychain_response', response: { ...response, request_id: req.request_id } }, window.location.origin)
  }

  document.addEventListener('swRequest_hive', (ev) => {
    const req = ev.detail
    if (!req || typeof req.request_id === 'undefined') return

    if (req.type === 'decode' || req.type === 'encode' || req.type === 'swap' || req.type === 'broadcast' || req.type === 'convert') {
      send(req, { success: false, error: 'unsupported', result: null, message: `Fire Hive Login does not support "${req.type}".` })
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
      chrome.runtime.sendMessage({ type: 'FHL_SIGN_BUFFER', username: req.username, message: req.message, authority: role }, (res) => {
        if (res && res.success) send(req, { success: true, result: res.signature, publicKey: res.publicKey, message: 'Message signed.' })
        else send(req, { success: false, error: (res && res.error) || 'error', result: null, message: (res && res.message) || 'Signing failed.' })
      })
      return
    }

    const op = buildOp(req)
    if (!op) { send(req, { success: false, error: 'unsupported', result: null, message: `Unsupported request type "${req.type}".` }); return }

    chrome.runtime.sendMessage({ type: 'FHL_SIGN', op, username: req.username || null }, (res) => {
      if (res && res.success) send(req, { success: true, result: res.result, message: 'Operation completed.' })
      else send(req, { success: false, error: (res && res.error) || 'error', result: null, message: (res && res.message) || 'Request failed.' })
    })
  })
})()
