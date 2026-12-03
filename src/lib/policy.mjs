// Policy: which operations sign silently and which require a confirmation click.
//
// Design rule: silent for reversible/low-harm posting ops and verified self-only
// Hive-Engine staking. Prompt when value leaves the account irreversibly, for all
// other active-authority ops, or for anything unrecognized (safe default).
// The policy is a property of the OPERATION, never of the requesting site's reputation.

// ---- Hive operations that are ALWAYS prompted (funds-out / governance / active) ----
const ALWAYS_PROMPT = new Set([
  'transfer',
  'transfer_to_savings',
  'transfer_from_savings',
  'cancel_transfer_from_savings',
  'transfer_to_vesting',       // power up
  'withdraw_vesting',          // power down
  'delegate_vesting_shares',
  'set_withdraw_vesting_route',
  'limit_order_create',        // HBD<->HIVE orders
  'limit_order_create2',
  'limit_order_cancel',
  'account_witness_vote',
  'account_witness_proxy',
  'update_proposal_votes',
  'create_proposal',
  'remove_proposal',
  'recurrent_transfer',
  'convert',
  'collateralized_convert',
  'escrow_transfer',
])

// ---- Hive operations that sign silently (reversible / low-harm) ----
const SILENT_OPS = new Set([
  'vote',
  'comment',
  'comment_options',
  'delete_comment',
  'custom_json',
  'claim_reward_balance',
  'account_update2', // authority fields are hard-blocked by isAuthorityChange()
])

const ENGINE_ID = 'ssc-mainnet-hive'

// Returns parsed Engine action { contract, action, payload, batch } or { batch: true }, or null.
export function parseEngineAction(json) {
  const parsed = safeParse(json)
  if (Array.isArray(parsed)) {
    if (parsed.length === 0) return null
    if (parsed.every((item) => item && typeof item === 'object' && !Array.isArray(item) && typeof item.contractName === 'string')) {
      if (parsed.length === 1) {
        const one = parsed[0]
        return {
          contract: one.contractName.toLowerCase(),
          action: String(one.contractAction || '').toLowerCase(),
          payload: one.contractPayload && typeof one.contractPayload === 'object' ? one.contractPayload : {},
          batch: false,
        }
      }
      return { batch: true, count: parsed.length }
    }
    if (typeof parsed[0] === 'string' && typeof parsed[1] === 'string' && parsed.length <= 3) {
      return {
        contract: parsed[0].toLowerCase(),
        action: parsed[1].toLowerCase(),
        payload: parsed[2] && typeof parsed[2] === 'object' ? parsed[2] : {},
        batch: false,
      }
    }
    return null
  }
  if (parsed && typeof parsed === 'object' && typeof parsed.contractName === 'string') {
    return {
      contract: parsed.contractName.toLowerCase(),
      action: String(parsed.contractAction || '').toLowerCase(),
      payload: parsed.contractPayload && typeof parsed.contractPayload === 'object' ? parsed.contractPayload : {},
      batch: false,
    }
  }
  return null
}

export function classify(opName, opData, authority = 'posting', account = null) {
  // 1. explicit funds-out / governance list
  if (ALWAYS_PROMPT.has(opName)) return { prompt: true, reason: `funds/governance op: ${opName}` }

  // 2. custom_json: posting-authority = silent (the bulk of dApp traffic — reversible);
  //    active-authority = prompt on everything except verified single-action self-only tokens.stake
  if (opName === 'custom_json') {
    if (authority !== 'active') return { prompt: false, reason: 'posting custom_json (reversible)' }
    const id = String(opData?.id || '').toLowerCase()

    if (id === ENGINE_ID) {
      const e = parseEngineAction(opData?.json)
      if (!e) return { prompt: true, reason: 'Hive-Engine op with unreadable payload' }
      if (e.batch) return { prompt: true, reason: 'Hive-Engine batch op (active)' }
      if (e.contract === 'tokens' && e.action === 'stake') {
        const p = e.payload || {}
        const ownAccount = Boolean(account) && String(p.to || '').toLowerCase() === String(account).toLowerCase()
        const complete = Boolean(p.symbol) && Boolean(p.quantity) && ownAccount
        return complete
          ? { prompt: false, reason: 'Hive-Engine tokens.stake (own account, complete payload)' }
          : { prompt: true, reason: 'Hive-Engine tokens.stake with missing or third-party recipient' }
      }
      return { prompt: true, reason: `Hive-Engine ${e.contract}.${e.action} (active)` }
    }
    if (id.startsWith('sm_')) {
      return { prompt: true, reason: `Splinterlands active op: ${id}` }
    }
    return { prompt: true, reason: `active custom_json: ${id || 'unknown'}` }
  }

  // 3. known reversible op
  if (SILENT_OPS.has(opName)) return { prompt: false, reason: 'reversible op' }

  // 4. unknown op — never silently sign what we don't recognize
  return { prompt: true, reason: `unknown op: ${opName}` }
}

function safeParse(json) {
  if (typeof json !== 'string') return json
  try { return JSON.parse(json) } catch { return null }
}

// Authority-change guard: block ANY op that would change account authorities or recovery.
// Fire Hive Login must never be usable to swap keys — the kill switch (owner key)
// lives in KeePassXC.
export function isAuthorityChange(opName, opData) {
  if (opName === 'account_update' || opName === 'account_update2') {
    const d = opData || {}
    return Boolean(d.owner || d.active || d.posting || d.memo_key)
  }
  return opName === 'change_recovery_account'
    || opName === 'request_account_recovery'
    || opName === 'recover_account'
    || opName === 'reset_account'
    || opName === 'set_reset_account'
    || opName === 'create_claimed_account'
    || opName === 'decline_voting_rights'
}

// Which key role does this op need? Uses the REAL Hive op field names.
//   custom_json.required_auths          → active authority
//   custom_json.required_posting_auths  → posting authority
// Returns 'unknown' for ops (or empty-auth custom_json) we cannot map — refused.
const ACTIVE_ONLY_OPS = new Set([...ALWAYS_PROMPT, 'account_update'])
const POSTING_OPS = new Set([
  'vote', 'comment', 'comment_options', 'delete_comment', 'custom_json', 'claim_reward_balance',
  'account_update2', // metadata-only (authority fields are blocked separately)
])

export function requiredAuthority(opName, opData) {
  if (opName === 'custom_json') {
    const d = opData || {}
    if (Array.isArray(d.required_auths) && d.required_auths.length > 0) return 'active'
    if (Array.isArray(d.required_posting_auths) && d.required_posting_auths.length > 0) return 'posting'
    return 'unknown'
  }
  if (ACTIVE_ONLY_OPS.has(opName)) return 'active'
  if (POSTING_OPS.has(opName)) return 'posting'
  return 'unknown'
}

const SIGNER_FIELDS = {
  vote: ['voter'],
  comment: ['author'],
  comment_options: ['author'],
  delete_comment: ['author'],
  claim_reward_balance: ['account'],
  transfer: ['from'],
  transfer_to_savings: ['from'],
  transfer_from_savings: ['from'],
  cancel_transfer_from_savings: ['from'],
  transfer_to_vesting: ['from'],
  recurrent_transfer: ['from'],
  delegate_vesting_shares: ['delegator'],
  withdraw_vesting: ['account'],
  set_withdraw_vesting_route: ['from_account'],
  limit_order_create: ['owner'],
  limit_order_create2: ['owner'],
  limit_order_cancel: ['owner'],
  convert: ['owner'],
  collateralized_convert: ['owner'],
  escrow_transfer: ['from'],
  account_witness_vote: ['account'],
  account_witness_proxy: ['account'],
  update_proposal_votes: ['voter'],
  create_proposal: ['creator'],
  remove_proposal: ['proposal_owner'],
  account_update: ['account'],
  account_update2: ['account'],
}

// Replace null/empty signer fields with the vaulted account (for Keychain calls with account=null).
// Non-empty fields are never overwritten so foreign-account requests still fail validation.
export function fillEmptyOpAccount(opName, opData, account) {
  if (!opData || typeof opData !== 'object' || !account) return opData
  const d = { ...opData }
  if (opName === 'custom_json') {
    if (Array.isArray(d.required_auths)) {
      d.required_auths = d.required_auths.map((x) => (x == null || x === '' ? account : x))
    }
    if (Array.isArray(d.required_posting_auths)) {
      d.required_posting_auths = d.required_posting_auths.map((x) => (x == null || x === '' ? account : x))
    }
    return d
  }
  const fields = SIGNER_FIELDS[opName]
  if (!fields) return d
  for (const f of fields) {
    if (d[f] == null || d[f] === '') d[f] = account
  }
  return d
}

// Verify every signer field in opData matches the vaulted account strictly.
export function validateOpSigner(opName, opData, account) {
  if (!opData || typeof opData !== 'object' || !account) {
    return { ok: false, reason: 'missing operation data or account' }
  }
  if (opName === 'custom_json') {
    if (!Array.isArray(opData.required_auths) || !Array.isArray(opData.required_posting_auths)) {
      return { ok: false, reason: 'custom_json must include required_auths and required_posting_auths arrays' }
    }
    if (opData.required_auths.length === 0 && opData.required_posting_auths.length === 0) {
      return { ok: false, reason: 'custom_json has no signing authority' }
    }
    for (const signer of [...opData.required_auths, ...opData.required_posting_auths]) {
      if (signer !== account) {
        return { ok: false, reason: `custom_json signer (${signer || 'empty'}) does not match @${account}` }
      }
    }
    return { ok: true }
  }
  const fields = SIGNER_FIELDS[opName]
  if (!fields) {
    return { ok: false, reason: `no signer field mapping for "${opName}"` }
  }
  for (const f of fields) {
    if (opData[f] !== account) {
      return { ok: false, reason: `operation field "${f}" (${opData[f] || 'empty'}) does not match @${account}` }
    }
  }
  return { ok: true }
}
