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

// Hive-Engine smart-contract actions (custom_json id: ssc_mainnet_1, active authority)
const ENGINE_SELL = new Set(['marketSell'])
const ENGINE_BUY = new Set(['marketBuy'])

export function classify(opName, opData, authority = 'posting') {
  // 1. explicit funds-out / governance list
  if (ALWAYS_PROMPT.has(opName)) return { prompt: true, reason: `funds/governance op: ${opName}` }

  // 2. custom_json: posting-authority = silent (the bulk of dApp traffic — reversible);
  //    active-authority = inspect the contract payload
  if (opName === 'custom_json') {
    if (authority !== 'active') return { prompt: false, reason: 'posting custom_json (reversible)' }
    const id = String(opData?.id || '').toLowerCase()
    const payload = safeParse(opData?.json)
    const action = Array.isArray(payload) ? String(payload[0] || '') : ''

    if (id === 'ssc_mainnet_1') {
      if (ENGINE_SELL.has(action)) return { prompt: true, reason: 'Hive-Engine market SELL (funds out)' }
      if (ENGINE_BUY.has(action)) return { prompt: false, reason: 'Hive-Engine market buy' }
      return { prompt: true, reason: `Hive-Engine active op: ${action || 'unknown'}` }
    }
    if (id.startsWith('sm_')) {
      // Splinterlands active ops: card delegation/rental/transfer can move assets → prompt
      // unless clearly a purchase (money into the game the user chose).
      if (action === 'market_purchase' || action === 'marketBuy') return { prompt: false, reason: 'Splinterlands market buy' }
      return { prompt: true, reason: `Splinterlands active op: ${action || 'unknown'}` }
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
export function requiredAuthority(opName, opData) {
  if (ALWAYS_PROMPT.has(opName)) return 'active'
  if (opName === 'custom_json') {
    const d = opData || {}
    if (Array.isArray(d.required_auths) && d.required_auths.length) return 'active'
    return 'posting'
  }
  return 'posting'
}
