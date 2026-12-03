// Fire Hive Login — import tab.
// NEVER sends a message containing private keys until it has confirmed, via a
// credentials-free status request, that the answering worker is the same compiled
// build and speaks the same import protocol. (Senior review: a v0.1.4 page paired
// with a still-running v0.1.3 worker reproduced the CryptoKey save error.)
const $ = (id) => document.getElementById(id)
const send = (msg) => chrome.runtime.sendMessage(msg)

const PAGE_BUILD = typeof window !== 'undefined' ? window.__FHL_BUILD_ID__ : undefined
const PAGE_PROTOCOL = typeof window !== 'undefined' ? window.__FHL_PROTOCOL__ : undefined

let compatible = false
let inFlight = false

function setEditable(on) {
  for (const id of ['in-user', 'in-posting', 'in-active']) $(id).disabled = !on
  $('save').disabled = !on
}

function reloadInstruction(where) {
  $(where).textContent = 'Reload Fire Hive Login on your extensions page (brave://extensions or about:addons), then reopen Manage keys.'
}

function clearSecrets() { $('in-posting').value = ''; $('in-active').value = '' }

function busy(on) {
  $('save').disabled = !compatible || on
  $('cancel').disabled = on
}

async function loadCurrent({ preserveOk = false } = {}) {
  setEditable(false)
  $('build-id').textContent = 'v' + String(PAGE_BUILD || 'dev').split('+')[0]
  $('cur-user').textContent = 'checking…'
  $('cur-keys').textContent = ''
  if (!preserveOk) {
    $('err').textContent = ''
    $('ok').textContent = ''
  }

  let res = null
  try {
    res = await send({ type: 'FHL_STATUS' })
  } catch (e) {
    res = null
    $('err').textContent = 'Could not reach the signer: ' + (e && e.message ? e.message : String(e))
  }
  if (!res) { reloadInstruction('cur-keys'); return }
  if (!res.success) {
    // unknown type / rejected / timed-out → stale or incompatible worker
    reloadInstruction('cur-keys')
    $('err').textContent = (res.error === 'UNKNOWN_TYPE' || res.error === 'SENDER_REJECTED')
      ? 'This tab is talking to an older signer.'
      : ((res.message || 'status read failed') + (res.error ? ` [${res.error}]` : ''))
    return
  }
  // Build/protocol gate — the answer must be THIS build and THIS protocol.
  if (res.buildId !== PAGE_BUILD || String(res.protocol) !== String(PAGE_PROTOCOL)) {
    reloadInstruction('cur-keys')
    $('err').textContent = `Signer build mismatch (page ${PAGE_BUILD}/${PAGE_PROTOCOL}, worker ${res.buildId}/${res.protocol}).`
    return
  }
  if (res.signerReady === false) {
    reloadInstruction('cur-keys')
    $('err').textContent = 'Signer not ready: ' + (res.signerError || 'unknown')
    return
  }
  compatible = true
  showState(res)
  setEditable(true)
}

function showState(s) {
  const cur = $('currently')
  const recover = $('recover')
  recover.classList.add('hidden')
  cur.classList.remove('bad')
  cur.querySelectorAll('.legacy-note').forEach((el) => el.remove())

  if (s.state === 'ready') {
    const roles = [s.hasPosting && 'posting', s.hasActive && 'active'].filter(Boolean)
    $('cur-user').textContent = '@' + s.username
    $('cur-keys').textContent = roles.join(' + ') + ' key' + (roles.length > 1 ? 's' : '') + ' saved'
    $('in-user').value = s.username
    if (s.legacy && s.legacy.ciphertext) {
      const n = document.createElement('div'); n.className = 'hint legacy-note'
      n.textContent = 'An unreadable vault from an older version also exists. Saving new keys replaces it.'
      cur.appendChild(n)
    }
  } else if (s.state === 'empty') {
    $('cur-user').textContent = 'nothing saved yet'
    $('cur-keys').textContent = (s.legacy && s.legacy.ciphertext)
      ? 'an unreadable vault from an older version exists — saving keys below replaces it'
      : ''
  } else {
    cur.classList.add('bad')
    $('cur-user').textContent = 'Saved keys are UNREADABLE'
    $('cur-keys').textContent = s.reason || 'the encryption key is no longer available'
    recover.classList.remove('hidden')
    $('recover-note').textContent = 'A previously saved vault cannot be read. Re-importing your keys from KeePassXC below will replace it, or reset to wipe it.'
  }
}

$('import-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  if (!compatible) { reloadInstruction('err'); return }
  if (inFlight) return
  inFlight = true
  busy(true)
  $('err').textContent = ''
  $('ok').textContent = 'Verifying keys against the Hive blockchain…'
  try {
    const username = $('in-user').value.trim().toLowerCase()
    const posting = $('in-posting').value.trim()
    const active = $('in-active').value.trim()
    if (!/^[a-z0-9.-]{3,16}$/.test(username)) { $('err').textContent = 'Invalid username.'; $('ok').textContent = ''; return }
    if (!posting) { $('err').textContent = 'Posting key is required.'; $('ok').textContent = ''; return }

    let res = null
    try {
      res = await send({ type: 'FHL_IMPORT_V2', protocol: String(PAGE_PROTOCOL), username, posting, active })
    } catch (err) {
      $('err').textContent = 'Signer rejected the request: ' + (err && err.message ? err.message : String(err))
      // Uncertain state: require a fresh status confirmation before another attempt.
      compatible = false; setEditable(false); clearSecrets()
      reloadInstruction('ok')
      return
    }
    if (res && res.success) {
      clearSecrets()
      $('ok').textContent = `Saved @${res.username} (${res.activeSaved ? 'posting + active' : 'posting'}) — verified on-chain and read back. You can close this tab.`
      $('cancel').textContent = 'Close'
      await loadCurrent({ preserveOk: true })
    } else if (res && (res.error === 'PROTOCOL_MISMATCH')) {
      $('ok').textContent = ''
      reloadInstruction('err')
      compatible = false; setEditable(false); clearSecrets()
      return
    } else {
      $('err').textContent = (res && res.message) || 'Import failed.'
      $('ok').textContent = ''
    }
  } finally {
    inFlight = false
    busy(false)
    if (!compatible) setEditable(false)
  }
})

for (const id of ['in-user', 'in-posting', 'in-active']) {
  $(id).addEventListener('input', () => { $('cancel').textContent = 'Cancel' })
}

$('cancel').addEventListener('click', () => {
  try {
    chrome.tabs.getCurrent((tab) => {
      if (!chrome.runtime.lastError && tab && tab.id !== undefined) {
        chrome.tabs.remove(tab.id)
      } else {
        window.close()
      }
    })
  } catch {
    window.close()
  }
})

$('btn-reset').addEventListener('click', async () => {
  if (!compatible) { reloadInstruction('err'); return }
  if (!confirm('Reset the vault? This wipes saved keys. Re-import from KeePassXC afterwards.')) return
  const res = await send({ type: 'FHL_RESET_VAULT' })
  $('ok').textContent = (res && res.success) ? 'Vault reset.' : ((res && res.message) || 'Reset failed.')
  loadCurrent()
})

// Ship disabled; enable only after a compatible status reply.
setEditable(false)
loadCurrent()
