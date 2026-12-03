// Policy: which operations sign silently and which require a confirmation click.
//
// Design rule: silent for everything reversible / low-harm. Prompt only when value
// leaves the account irreversibly — or for anything we don't recognize (safe default).
// The policy is a property of the OPERATION, never of the requesting site's reputation.

// ---- Hive operations that are ALWAYS prompted (funds-out / governance) ----
const ALWAYS_PROMPT = new Set([
  'transfer',
  'transfer_to_savings',
  'transfer_from_savings',
  'cancel_transfer_from_savings',
  'withdraw_vesting',          // power down
  'delegate_vesting_shares',
  'set_withdraw_vesting_route',
  'limit_order_create',        // HBD<->HIVE sells
  'limit_order_create2',
  'limit_order_cancel',
  'account_witness_vote',
  'account_witness_proxy',
  'update_proposal_votes',
])

// ---- Hive operations that sign silently (reversible / low-harm) ----
const SILENT_OPS = new Set([
  'vote',
  'comment',
  'delete_comment',
  'custom_json',
  'claim_reward_balance',
])

// Hive-Engine smart-contract actions (custom_json id: ssc-mainnet-hive, active authority)
// Real payload shapes (per Keychain reference):
//   object form: { contractName:'tokens', contractAction:'transfer', contractPayload:{...} }
//   array form:  ['tokens', 'transfer', {...}]   (some dApps)
const ENGINE_ID = 'ssc-mainnet-hive'
const ENGINE_SELL = new Set(['marketsell'])
const ENGINE_BUY = new Set(['marketbuy'])
const ENGINE_STAKE = new Set(['stake']) // staking into a contract = reversible via unstake

// Returns { contract, action, payload } for a custom_json json field, or null.
export function parseEngineAction(json) {
  const parsed = safeParse(json)
  if (Array.isArray(parsed) && parsed.length >= 2) {
    return { contract: String(parsed[0] || '').toLowerCase(), action: String(parsed[1] || '').toLowerCase(), payload: parsed[2] || {} }
  }
  if (parsed && typeof parsed === 'object' && parsed.contractName) {
    return { contract: String(parsed.contractName).toLowerCase(), action: String(parsed.contractAction).toLowerCase(), payload: parsed.contractPayload || {} }
  }
  return null
}

export function classify(opName, opData, authority = 'posting') {
  // 1. explicit funds-out / governance list
  if (ALWAYS_PROMPT.has(opName)) return { prompt: true, reason: `funds/governance op: ${opName}` }

  // 2. custom_json: posting-authority = silent (the bulk of dApp traffic — reversible);
  //    active-authority = inspect the contract payload
  if (opName === 'custom_json') {
    if (authority !== 'active') return { prompt: false, reason: 'posting custom_json (reversible)' }
    const id = String(opData?.id || '').toLowerCase()
    // active-authority custom_json: inspect the contract payload

    if (id === ENGINE_ID) {
      const e = parseEngineAction(opData?.json)
      if (!e) return { prompt: true, reason: 'Hive-Engine op with unreadable payload' }
      if (e.contract === 'tokens') {
        if (ENGINE_SELL.has(e.action)) return { prompt: true, reason: `Hive-Engine tokens.${e.action} (funds out)` }
        // Silent BUY/STAKE require a COMPLETE, well-formed payload — not just the action label.
        if (ENGINE_BUY.has(e.action)) {
          const p = e.payload || {}
          const complete = p.symbol && p.quantity && (p.price || p.market)
          return complete
            ? { prompt: false, reason: 'Hive-Engine tokens.marketBuy (complete payload)' }
            : { prompt: true, reason: 'Hive-Engine tokens.marketBuy with incomplete payload' }
        }
        if (ENGINE_STAKE.has(e.action)) {
          const p = e.payload || {}
          const complete = p.symbol && p.quantity && !p.to // a 'to' field means gifting/staking FOR someone else
          return complete
            ? { prompt: false, reason: 'Hive-Engine tokens.stake (own account, complete payload)' }
            : { prompt: true, reason: 'Hive-Engine tokens.stake with incomplete/third-party payload' }
        }
      }
      // every other Engine contract/action under active authority prompts (transfer, issue, delegate…)
      return { prompt: true, reason: `Hive-Engine ${e.contract}.${e.action} (active)` }
    }
    if (id.startsWith('sm_')) {
      // Splinterlands active ops: only the exact market-purchase contract/action signs
      // silently, and only with a complete payload. Everything else prompts.
      const e = parseEngineAction(opData?.json)
      const p = (e && e.payload) || {}
      const isPurchase = e && e.action === 'market_purchase' && (p.items || p.card_id || p.market_id) && (p.currency || p.payment)
      if (isPurchase) return { prompt: false, reason: 'Splinterlands market_purchase (complete payload)' }
      return { prompt: true, reason: `Splinterlands active op: ${(e && e.action) || 'unknown'}` }
    }
    return { prompt: true, reason: 'active custom_json (unknown contract)' }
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

// Authority-change guard: block ANY op that would change account authorities.
// Fire Hive Login must never be usable to swap keys — the kill switch (owner key)
// lives in KeePassXC.
export function isAuthorityChange(opName, opData) {
  if (opName === 'account_update' || opName === 'account_update2') {
    const d = opData || {}
    return Boolean(d.owner || d.active || d.posting || d.memo_key)
  }
  return opName === 'change_recovery_account'
    || opName === 'request_account_recovery'
    || opName === 'create_claimed_account'
}

// Which key role does this op need? Uses the REAL Hive op field names.
//   custom_json.required_auths          → active authority
//   custom_json.required_posting_auths  → posting authority
// Returns 'unknown' for ops we cannot map — the worker refuses those (never a posting-key fallback).
const ACTIVE_ONLY_OPS = new Set(ALWAYS_PROMPT)
const POSTING_OPS = new Set([
  'vote', 'comment', 'delete_comment', 'custom_json', 'claim_reward_balance',
  'account_update', // metadata-only (authority fields are blocked separately)
])

export function requiredAuthority(opName, opData) {
  if (opName === 'custom_json') {
    const d = opData || {}
    if (Array.isArray(d.required_auths) && d.required_auths.length) return 'active'
    return 'posting'
  }
  if (ACTIVE_ONLY_OPS.has(opName)) return 'active'
  if (POSTING_OPS.has(opName)) return 'posting'
  return 'unknown'
}
