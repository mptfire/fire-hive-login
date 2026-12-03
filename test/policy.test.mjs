import { test } from 'node:test'
import assert from 'node:assert/strict'
import { classify, isAuthorityChange, requiredAuthority } from '../src/lib/policy.mjs'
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

test('Hive-Engine SELL prompts, BUY is silent, token transfer prompts', () => {
  const he = (action) => ({ id: 'ssc_mainnet_1', required_auths: ['me'], required_posting_auths: [], json: JSON.stringify([action, {}]) })
  assert.equal(classify('custom_json', he('marketSell'), 'active').prompt, true)
  assert.equal(classify('custom_json', he('marketBuy'), 'active').prompt, false)
  assert.equal(classify('custom_json', he('transfer'), 'active').prompt, true)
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
  // Field is required_auths — a wrong field name here would sign Engine transfers
  // with the posting key and mis-classify them as silent.
  assert.equal(requiredAuthority('custom_json', { required_auths: ['me'], required_posting_auths: [] }), 'active')
})

test('REGRESSION: active Engine transfer is never treated as silent posting traffic', () => {
  const op = { id: 'ssc_mainnet_1', required_auths: ['me'], required_posting_auths: [],
    json: JSON.stringify(['transfer', { contractName: 'tokens', contractAction: 'transfer', contractPayload: { symbol: 'DEC', to: 'evil', quantity: '9999' } }]) }
  const authority = requiredAuthority('custom_json', op)
  assert.equal(authority, 'active')
  assert.equal(classify('custom_json', op, authority).prompt, true)
})

// ---- WIF well-formedness ----
test('WIF validation accepts 51-char 5-prefixed keys, rejects garbage', () => {
  // A structurally valid WIF shape (real key not required for shape test)
  assert.equal(isWellFormedWif('5Kd5N7Uwcv5BqPm3QrF2xYmFv3VtBpC4YhRjPfS6dTqNvW8xAzZ'), true)
  assert.equal(isWellFormedWif('not-a-key'), false)
  assert.equal(isWellFormedWif(''), false)
  assert.equal(isWellFormedWif(null), false)
})
