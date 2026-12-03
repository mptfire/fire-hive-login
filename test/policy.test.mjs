import { test } from 'node:test'
import assert from 'node:assert/strict'
import { classify, isAuthorityChange, requiredAuthority, parseEngineAction } from '../src/lib/policy.mjs'
import { isWellFormedWif } from '../src/lib/vault.mjs'

// ---- policy: silent vs prompt ----
test('funds-out and governance ops always prompt', () => {
  for (const op of ['transfer', 'withdraw_vesting', 'delegate_vesting_shares', 'transfer_to_savings', 'limit_order_create', 'account_witness_vote']) {
    assert.equal(classify(op, {}, 'active').prompt, true, op)
  }
})

test('reversible posting ops sign silently', () => {
  for (const op of ['vote', 'comment', 'delete_comment', 'claim_reward_balance']) {
    assert.equal(classify(op, {}, 'posting').prompt, false, op)
  }
})

test('posting-authority custom_json is silent (dApp traffic)', () => {
  const cj = { id: 'sm_battle', json: '["battle",{}]', required_posting_auths: ['me'] }
  assert.equal(classify('custom_json', cj, 'posting').prompt, false)
})

// ---- Hive-Engine: REAL wire format (ssc-mainnet-hive + contract object) ----
const he = (action, payload = {}, form = 'object') => ({
  id: 'ssc-mainnet-hive', required_auths: ['me'], required_posting_auths: [],
  json: form === 'object'
    ? JSON.stringify({ contractName: 'tokens', contractAction: action, contractPayload: payload })
    : JSON.stringify(['tokens', action, payload]),
})

test('Engine SELL prompts, complete BUY/STAKE silent, token TRANSFER prompts', () => {
  assert.equal(classify('custom_json', he('marketSell', { symbol: 'DEC', quantity: '10' }), 'active').prompt, true)
  // silent BUY requires a complete payload (symbol + quantity + price/market)
  assert.equal(classify('custom_json', he('marketBuy', { symbol: 'DEC', quantity: '10', price: '0.5' }), 'active').prompt, false)
  assert.equal(classify('custom_json', he('marketBuy', { symbol: 'DEC' }), 'active').prompt, true, 'incomplete buy must prompt')
  // silent STAKE requires own-account complete payload
  assert.equal(classify('custom_json', he('stake', { symbol: 'SPS', quantity: '5' }), 'active').prompt, false)
  assert.equal(classify('custom_json', he('stake', { symbol: 'SPS', quantity: '5', to: 'someone' }), 'active').prompt, true, 'third-party stake must prompt')
  assert.equal(classify('custom_json', he('stake', { symbol: 'SPS' }), 'active').prompt, true, 'incomplete stake must prompt')
  assert.equal(classify('custom_json', he('transfer', { symbol: 'DEC', to: 'evil', quantity: '9999' }), 'active').prompt, true)
})

test('Engine array-form payload parses identically', () => {
  assert.equal(classify('custom_json', he('marketSell', { symbol: 'DEC' }, 'array'), 'active').prompt, true)
  assert.equal(classify('custom_json', he('transfer', { symbol: 'DEC' }, 'array'), 'active').prompt, true)
  assert.deepEqual(parseEngineAction(['tokens', 'transfer', { symbol: 'DEC' }]), { contract: 'tokens', action: 'transfer', payload: { symbol: 'DEC' } })
  assert.deepEqual(parseEngineAction({ contractName: 'tokens', contractAction: 'stake', contractPayload: { symbol: 'SPS' } }), { contract: 'tokens', action: 'stake', payload: { symbol: 'SPS' } })
  assert.equal(parseEngineAction('not json'), null)
})

test('Engine op with unreadable payload prompts (safe default)', () => {
  const bad = { id: 'ssc-mainnet-hive', required_auths: ['me'], json: '{{{' }
  assert.equal(classify('custom_json', bad, 'active').prompt, true)
})

test('Splinterlands: only a COMPLETE market_purchase is silent', () => {
  const sm = (a, p = {}) => ({ id: 'sm_market', required_auths: ['me'], json: JSON.stringify({ contractName: 'market', contractAction: a, contractPayload: p }) })
  assert.equal(classify('custom_json', sm('market_purchase', { items: ['x'], currency: 'DEC' }), 'active').prompt, false)
  assert.equal(classify('custom_json', sm('market_purchase', {}), 'active').prompt, true, 'incomplete purchase must prompt')
  assert.equal(classify('custom_json', sm('gift_cards', { items: ['x'], currency: 'DEC' }), 'active').prompt, true)
})

test('unknown op is a prompt (safe default)', () => {
  assert.equal(classify('brand_new_op', {}, 'posting').prompt, true)
})

// ---- authority guard ----
test('authority-changing ops are blocked', () => {
  assert.equal(isAuthorityChange('account_update', { active: { key_auths: [] } }), true)
  assert.equal(isAuthorityChange('account_update', { posting: {} }), true)
  assert.equal(isAuthorityChange('change_recovery_account', {}), true)
})

test('metadata-only account_update is allowed', () => {
  assert.equal(isAuthorityChange('account_update', { json_metadata: '{}' }), false)
})

// ---- required authority ----
test('requiredAuthority routes keys correctly (real Hive field names)', () => {
  assert.equal(requiredAuthority('transfer', {}), 'active')
  assert.equal(requiredAuthority('custom_json', { required_posting_auths: ['me'] }), 'posting')
  // REGRESSION: active-authority custom_json must route to the ACTIVE key.
  assert.equal(requiredAuthority('custom_json', { required_auths: ['me'], required_posting_auths: [] }), 'active')
})

test('REGRESSION (review): unknown ops return "unknown" authority — never a posting-key fallback', () => {
  assert.equal(requiredAuthority('some_op_we_never_mapped', {}), 'unknown')
  assert.equal(requiredAuthority('witness_update', {}), 'unknown')
})

test('REGRESSION: active Engine transfer is never treated as silent posting traffic', () => {
  const op = he('transfer', { symbol: 'DEC', to: 'evil', quantity: '9999' })
  const authority = requiredAuthority('custom_json', op)
  assert.equal(authority, 'active')
  assert.equal(classify('custom_json', op, authority).prompt, true)
})

// ---- WIF well-formedness ----
test('WIF validation accepts 51-char 5-prefixed keys, rejects garbage', () => {
  assert.equal(isWellFormedWif('5Kd5N7Uwcv5BqPm3QrF2xYmFv3VtBpC4YhRjPfS6dTqNvW8xAzZ'), true)
  assert.equal(isWellFormedWif('not-a-key'), false)
  assert.equal(isWellFormedWif(''), false)
  assert.equal(isWellFormedWif(null), false)
})
