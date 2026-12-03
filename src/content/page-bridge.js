// Fire Hive Login — page-world bridge (MAIN world). Exposes a hive_keychain-shaped API.
// Pages talk to this; it relays to the isolated-world content script via postMessage.
// Only Keychain-shaped requests cross this boundary — never key material.
(function () {
  if (window.hive_keychain && window.hive_keychain.__fhl) return

  let seq = 0
  const pending = new Map()

  function call(payload) {
    return new Promise((resolve) => {
      const id = ++seq
      pending.set(id, resolve)
      window.postMessage({ __fhl: true, kind: 'request', id, payload }, '*')
    })
  }

  window.addEventListener('message', (ev) => {
    if (ev.source !== window || !ev.data || !ev.data.__fhl || ev.data.kind !== 'response') return
    const resolve = pending.get(ev.data.id)
    if (!resolve) return
    pending.delete(ev.data.id)
    resolve(ev.data.res)
  })

  const engine = (contractAction, contractPayload) =>
    ['custom_json', {
      id: 'ssc_mainnet_1',
      required_auths: [current],
      required_posting_auths: [],
      json: JSON.stringify([contractAction, { contractName: 'tokens', contractAction, contractPayload }]),
    }]

  let current = '' // username for the current call (set per wrap())

  // Keychain-style: (username, ...args, callback). We build a Hive operation.
  function makeOp(method, username, args) {
    current = username
    switch (method) {
      case 'vote': {
        const [author, permlink, weight] = args
        return ['vote', { voter: username, author, permlink, weight }]
      }
      case 'post':
      case 'comment': {
        const [parentAuthor, parentPermlink, permlink, title, body, jsonMeta] = args
        return ['comment', {
          parent_author: parentAuthor || '', parent_permlink: parentPermlink || '',
          author: username, permlink, title: title || '', body: body || '',
          json_metadata: typeof jsonMeta === 'string' ? jsonMeta : JSON.stringify(jsonMeta || {}),
        }]
      }
      case 'customJson': {
        const [id, auths, postingAuths, json] = args
        return ['custom_json', {
          id: String(id),
          required_auths: Array.isArray(auths) ? auths : [],
          required_posting_auths: Array.isArray(postingAuths) ? postingAuths : [username],
          json: typeof json === 'string' ? json : JSON.stringify(json),
        }]
      }
      case 'transfer': {
        const [to, amount, memo] = args
        return ['transfer', { from: username, to, amount, memo: memo || '' }]
      }
      case 'transferHiveTokens':
      case 'transferTk': {
        // Keychain arg order: (username, to, amount, symbol, memo, ...)
        const [to, amount, symbol, memo] = args
        return engine('transfer', { symbol, to, quantity: amount, memo: memo || '' })
      }
      case 'delegateHiveTokens': {
        const [to, amount, symbol] = args
        return engine('delegate', { symbol, to, quantity: amount })
      }
      case 'undelegateHiveTokens': {
        const [to, amount, symbol] = args
        return engine('undelegate', { symbol, to, quantity: amount })
      }
      case 'stakeHiveTokens': {
        const [symbol, amount] = args
        return engine('stake', { symbol, quantity: amount })
      }
      case 'unstakeHiveTokens': {
        const [symbol, amount] = args
        return engine('unstake', { symbol, quantity: amount })
      }
      case 'sendToken': {
        const [to, amount, memo] = args
        return ['transfer', { from: username, to, amount, memo: memo || '' }]
      }
      case 'withdrawVesting': {
        const [amount] = args
        return ['withdraw_vesting', { account: username, vesting_shares: amount }]
      }
      case 'delegateVestingShares': {
        const [to, amount] = args
        return ['delegate_vesting_shares', { delegator: username, delegatee: to, vesting_shares: amount }]
      }
      case 'witnessVote': {
        const [witness, approve] = args
        return ['account_witness_vote', { account: username, witness, approve: Boolean(approve) }]
      }
      case 'proxy': {
        const [proxy] = args
        return ['account_witness_proxy', { account: username, proxy: proxy || '' }]
      }
      default:
        throw new Error(`Fire Hive Login: unsupported method "${method}"`)
    }
  }

  function wrap(method) {
    return function (...args) {
      const cb = typeof args[args.length - 1] === 'function' ? args.pop() : () => {}
      try {
        const username = typeof args[0] === 'string' ? args[0] : ''
        if (!username) throw new Error('Fire Hive Login: username required as first argument')
        const op = makeOp(method, username, args.slice(1))
        call({ kind: 'op', op, username }).then((res) => {
          if (res && res.success) cb(null, res.result)
          else cb(new Error((res && res.message) || 'Fire Hive Login: request failed'))
        })
      } catch (e) {
        cb(e)
      }
    }
  }

  // Buffer signing (login challenges): Keychain signature is
  // requestSignBuffer(account, message, keyType, cb, rpc?)  →  cb(err, {signature, ...})
  function requestSignBuffer(...args) {
    const cb = typeof args[args.length - 1] === 'function' ? args.pop() : () => {}
    const [account, message, keyType] = args
    call({ kind: 'buffer', username: account, message, authority: keyType === 'active' ? 'active' : 'posting' })
      .then((res) => {
        if (res && res.success) cb(null, { signature: res.signature, key: keyType || 'posting' })
        else cb(new Error((res && res.message) || 'Fire Hive Login: signBuffer failed'))
      })
  }

  const api = { __fhl: true, requestSignBuffer }
  for (const m of [
    'vote', 'post', 'comment', 'customJson', 'transfer',
    'transferHiveTokens', 'transferTk', 'delegateHiveTokens', 'undelegateHiveTokens',
    'stakeHiveTokens', 'unstakeHiveTokens', 'sendToken', 'withdrawVesting',
    'delegateVestingShares', 'witnessVote', 'proxy',
  ]) {
    api[m] = wrap(m)
  }

  window.hive_keychain = api
})()
