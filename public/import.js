// Fire Hive Login — import window. Stays open until Save or Cancel.
// Handles three vault states explicitly: empty / ready / unreadable.
const $ = (id) => document.getElementById(id)
const send = (msg) => chrome.runtime.sendMessage(msg)

function showState(s) {
  const cur = $('currently')
  const recover = $('recover')
  recover.classList.add('hidden')
  cur.classList.remove('bad')

  if (s.signerReady === false) {
    cur.classList.add('bad')
    $('cur-user').textContent = 'Signer not ready'
    $('cur-keys').textContent = s.signerError || ''
    $('save').disabled = true
    return
  }
  if (s.state === 'ready') {
    const roles = [s.hasPosting && 'posting', s.hasActive && 'active'].filter(Boolean)
    $('cur-user').textContent = '@' + s.username
    $('cur-keys').textContent = roles.join(' + ') + ' key' + (roles.length > 1 ? 's' : '') + ' saved'
    $('in-user').value = s.username
  } else if (s.state === 'empty') {
    $('cur-user').textContent = 'nothing saved yet'
    $('cur-keys').textContent = s.legacy ? 'a broken vault entry from an older version exists — Save will replace it' : ''
  } else {
    // unreadable: a vault exists but cannot be decrypted. Never claim "nothing saved".
    cur.classList.add('bad')
    $('cur-user').textContent = 'Saved keys are UNREADABLE'
    $('cur-keys').textContent = s.reason || 'the encryption key is no longer available'
    recover.classList.remove('hidden')
    $('recover-note').textContent = 'A previously saved vault cannot be read. Re-importing your keys from KeePassXC below will replace it, or reset to wipe it.'
  }
}

async function loadCurrent() {
  const res = await send({ type: 'FHL_STATUS' })
  if (res && res.success) showState(res)
  else { $('err').textContent = (res && res.message) || 'status read failed'; }
}

$('import-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  $('err').textContent = ''
  $('ok').textContent = ''
  $('save').disabled = true
  const username = $('in-user').value.trim().toLowerCase()
  const posting = $('in-posting').value.trim()
  const active = $('in-active').value.trim()

  if (!/^[a-z0-9.-]{3,16}$/.test(username)) { $('err').textContent = 'Invalid username.'; $('save').disabled = false; return }
  if (!posting) { $('err').textContent = 'Posting key is required.'; $('save').disabled = false; return }
  $('ok').textContent = 'Verifying keys against the Hive blockchain…'

  const res = await send({ type: 'FHL_IMPORT', username, posting, active })
  $('save').disabled = false
  if (res && res.success) {
    $('in-posting').value = ''
    $('in-active').value = ''
    const saved = res.activeSaved ? 'posting + active' : 'posting'
    $('ok').textContent = `Saved @${res.username} (${saved}) — verified on-chain and read back. You can close this tab.`
    loadCurrent()
  } else {
    $('err').textContent = (res && res.message) || 'Import failed.'
  }
})

$('cancel').addEventListener('click', () => window.close())

$('btn-reset').addEventListener('click', async () => {
  if (!confirm('Reset the vault? This wipes saved keys. Re-import from KeePassXC afterwards.')) return
  const res = await send({ type: 'FHL_RESET_VAULT' })
  $('ok').textContent = (res && res.success) ? 'Vault reset.' : ((res && res.message) || 'Reset failed.')
  loadCurrent()
})

loadCurrent()
