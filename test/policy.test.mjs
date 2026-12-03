import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { classify, isAuthorityChange, requiredAuthority, parseEngineAction, fillEmptyOpAccount, validateOpSigner } from '../src/lib/policy.mjs'
import { isWellFormedWif, verifyWifChecksum } from '../src/lib/vault.mjs'

const require = createRequire(import.meta.url)
const hive = require('hive-tx')

// ---- policy: silent vs prompt ----
test('funds-out and governance ops always prompt', () => {
  for (const op of [
    'transfer', 'withdraw_vesting', 'delegate_vesting_shares', 'transfer_to_savings',
    'limit_order_create', 'account_witness_vote', 'transfer_to_vesting',
    'recurrent_transfer', 'convert', 'create_proposal',
  ]) {
    assert.equal(classify(op, {}, 'active', 'me').prompt, true, op)
  }
})

test('reversible posting ops sign silently', () => {
  for (const op of ['vote', 'comment', 'comment_options', 'delete_comment', 'claim_reward_balance', 'account_update2']) {
    assert.equal(classify(op, {}, 'posting', 'me').prompt, false, op)
  }
})

test('posting-authority custom_json is silent (dApp traffic)', () => {
  const cj = { id: 'sm_battle', json: '["battle",{}]', required_posting_auths: ['me'] }
  assert.equal(classify('custom_json', cj, 'posting', 'me').prompt, false)
})

// ---- Hive-Engine: REAL wire format (ssc-mainnet-hive + contract object) ----
const he = (contractName, action, payload = {}, form = 'object') => ({
  id: 'ssc-mainnet-hive', required_auths: ['me'], required_posting_auths: [],
  json: form === 'object'
    ? JSON.stringify({ contractName, contractAction: action, contractPayload: payload })
    : JSON.stringify([contractName, action, payload]),
})

test('active Engine ops: only single self-only tokens.stake is silent; buys, sells, transfers, batches prompt', () => {
  assert.equal(classify('custom_json', he('market', 'buy', { symbol: 'DEC', quantity: '10', price: '0.5' }), 'active', 'me').prompt, true, 'market.buy must prompt')
  assert.equal(classify('custom_json', he('market', 'sell', { symbol: 'DEC', quantity: '10', price: '0.5' }), 'active', 'me').prompt, true, 'market.sell must prompt')
  assert.equal(classify('custom_json', he('tokens', 'marketBuy', { symbol: 'DEC', quantity: '10', price: '0.5' }), 'active', 'me').prompt, true, 'tokens.marketBuy must prompt')
  assert.equal(classify('custom_json', he('tokens', 'marketSell', { symbol: 'DEC', quantity: '10' }), 'active', 'me').prompt, true, 'tokens.marketSell must prompt')
  assert.equal(classify('custom_json', he('tokens', 'transfer', { symbol: 'DEC', to: 'evil', quantity: '9999' }), 'active', 'me').prompt, true, 'tokens.transfer must prompt')

  // Silent STAKE requires complete payload + to === vaulted account
  assert.equal(classify('custom_json', he('tokens', 'stake', { to: 'me', symbol: 'SPS', quantity: '5' }), 'active', 'me').prompt, false)
  assert.equal(classify('custom_json', he('tokens', 'stake', { symbol: 'SPS', quantity: '5' }), 'active', 'me').prompt, true, 'missing to must prompt')
  assert.equal(classify('custom_json', he('tokens', 'stake', { symbol: 'SPS', quantity: '5', to: 'someone' }), 'active', 'me').prompt, true, 'third-party stake must prompt')
  assert.equal(classify('custom_json', he('tokens', 'stake', { symbol: 'SPS', quantity: '5', to: 'me' }), 'active', null).prompt, true, 'missing vault account must prompt')
  assert.equal(classify('custom_json', he('tokens', 'stake', { symbol: 'SPS', to: 'me' }), 'active', 'me').prompt, true, 'incomplete stake must prompt')

  // Batch Engine payloads always prompt
  const batchOp = {
    id: 'ssc-mainnet-hive', required_auths: ['me'], required_posting_auths: [],
    json: JSON.stringify([
      { contractName: 'tokens', contractAction: 'stake', contractPayload: { to: 'me', symbol: 'SPS', quantity: '5' } },
      { contractName: 'tokens', contractAction: 'transfer', contractPayload: { to: 'evil', symbol: 'DEC', quantity: '100' } },
    ]),
  }
  assert.equal(classify('custom_json', batchOp, 'active', 'me').prompt, true, 'batch op must prompt')
})

test('Engine array-form, single-element array, and tuple payloads parse properly', () => {
  assert.equal(classify('custom_json', he('tokens', 'marketSell', { symbol: 'DEC' }, 'array'), 'active', 'me').prompt, true)
  assert.equal(classify('custom_json', he('tokens', 'transfer', { symbol: 'DEC' }, 'array'), 'active', 'me').prompt, true)
  assert.deepEqual(parseEngineAction(['tokens', 'transfer', { symbol: 'DEC' }]), { contract: 'tokens', action: 'transfer', payload: { symbol: 'DEC' }, batch: false })
  assert.deepEqual(parseEngineAction({ contractName: 'tokens', contractAction: 'stake', contractPayload: { symbol: 'SPS' } }), { contract: 'tokens', action: 'stake', payload: { symbol: 'SPS' }, batch: false })
  assert.deepEqual(parseEngineAction([{ contractName: 'tokens', contractAction: 'stake', contractPayload: { to: 'me', symbol: 'SPS', quantity: '1' } }]), { contract: 'tokens', action: 'stake', payload: { to: 'me', symbol: 'SPS', quantity: '1' }, batch: false })
  assert.equal(parseEngineAction('not json'), null)
})

test('Engine op with unreadable payload prompts (safe default)', () => {
  const bad = { id: 'ssc-mainnet-hive', required_auths: ['me'], json: '{{{' }
  assert.equal(classify('custom_json', bad, 'active', 'me').prompt, true)
})

test('Splinterlands: active ops (including sm_market_purchase) prompt; posting sm_battle is silent', () => {
  const smPurchase = { id: 'sm_market_purchase', required_auths: ['me'], required_posting_auths: [], json: JSON.stringify({ items: ['x'], price: 10, currency: 'DEC' }) }
  assert.equal(classify('custom_json', smPurchase, 'active', 'me').prompt, true)
  const smBattle = { id: 'sm_battle', required_auths: [], required_posting_auths: ['me'], json: JSON.stringify({ match_id: '1' }) }
  assert.equal(classify('custom_json', smBattle, 'posting', 'me').prompt, false)
})

test('unknown op is a prompt (safe default)', () => {
  assert.equal(classify('brand_new_op', {}, 'posting', 'me').prompt, true)
})

// ---- authority guard ----
test('authority-changing and recovery ops are blocked', () => {
  assert.equal(isAuthorityChange('account_update', { active: { key_auths: [] } }), true)
  assert.equal(isAuthorityChange('account_update2', { posting: {} }), true)
  assert.equal(isAuthorityChange('account_update2', { owner: {} }), true)
  assert.equal(isAuthorityChange('account_update2', { memo_key: 'STM...' }), true)
  for (const op of ['change_recovery_account', 'request_account_recovery', 'recover_account', 'reset_account', 'set_reset_account', 'create_claimed_account', 'decline_voting_rights']) {
    assert.equal(isAuthorityChange(op, {}), true, op)
  }
})

test('metadata-only account_update2 is posting; metadata-only account_update is active', () => {
  assert.equal(isAuthorityChange('account_update2', { json_metadata: '{}', posting_json_metadata: '{}' }), false)
  assert.equal(requiredAuthority('account_update2', { json_metadata: '{}' }), 'posting')
  assert.equal(isAuthorityChange('account_update', { json_metadata: '{}' }), false)
  assert.equal(requiredAuthority('account_update', { json_metadata: '{}' }), 'active')
})

// ---- required authority ----
test('requiredAuthority routes keys correctly (real Hive field names) and refuses empty custom_json auths', () => {
  assert.equal(requiredAuthority('transfer', {}), 'active')
  assert.equal(requiredAuthority('custom_json', { required_posting_auths: ['me'] }), 'posting')
  assert.equal(requiredAuthority('custom_json', { required_auths: ['me'], required_posting_auths: [] }), 'active')
  assert.equal(requiredAuthority('custom_json', { required_auths: [], required_posting_auths: [] }), 'unknown')
})

test('REGRESSION (review): unknown ops return "unknown" authority — never a posting-key fallback', () => {
  assert.equal(requiredAuthority('some_op_we_never_mapped', {}), 'unknown')
  assert.equal(requiredAuthority('witness_update', {}), 'unknown')
})

test('REGRESSION: active Engine transfer is never treated as silent posting traffic', () => {
  const op = he('tokens', 'transfer', { symbol: 'DEC', to: 'evil', quantity: '9999' })
  const authority = requiredAuthority('custom_json', op)
  assert.equal(authority, 'active')
  assert.equal(classify('custom_json', op, authority, 'me').prompt, true)
})

// ---- signer matching ----
test('fillEmptyOpAccount and validateOpSigner enforce signer matching', () => {
  const filledTransfer = fillEmptyOpAccount('transfer', { from: null, to: 'bob', amount: '1.000 HIVE' }, 'alice')
  assert.equal(filledTransfer.from, 'alice')
  assert.equal(validateOpSigner('transfer', filledTransfer, 'alice').ok, true)

  // Non-empty foreign field is never overwritten and fails validation
  const foreignTransfer = fillEmptyOpAccount('transfer', { from: 'mallory', to: 'bob', amount: '1.000 HIVE' }, 'alice')
  assert.equal(foreignTransfer.from, 'mallory')
  assert.equal(validateOpSigner('transfer', foreignTransfer, 'alice').ok, false)

  const filledCj = fillEmptyOpAccount('custom_json', { id: 'sm_battle', required_auths: [], required_posting_auths: [null], json: '{}' }, 'alice')
  assert.deepEqual(filledCj.required_posting_auths, ['alice'])
  assert.equal(validateOpSigner('custom_json', filledCj, 'alice').ok, true)

  const mixedCj = { id: 'sm_battle', required_auths: ['alice'], required_posting_auths: ['mallory'], json: '{}' }
  assert.equal(validateOpSigner('custom_json', mixedCj, 'alice').ok, false)
})

// ---- WIF well-formedness & Base58Check checksum ----
test('WIF validation checks shape and Base58Check checksum', async () => {
  const realWif = hive.PrivateKey.fromSeed('checksum-test').toString()
  const badChecksumWif = realWif.slice(0, -1) + (realWif.slice(-1) === '1' ? '2' : '1')
  assert.equal(isWellFormedWif(realWif), true)
  assert.equal(isWellFormedWif(badChecksumWif), true)
  assert.equal(await verifyWifChecksum(realWif), true)
  assert.equal(await verifyWifChecksum(badChecksumWif), false, 'mutated checksum must fail')
  assert.equal(isWellFormedWif('not-a-key'), false)
  assert.equal(await verifyWifChecksum('not-a-key'), false)
  assert.equal(isWellFormedWif(''), false)
  assert.equal(isWellFormedWif(null), false)
})
