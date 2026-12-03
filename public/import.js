// Fire Hive Login — import window. Stays open until Save or Cancel.
const $ = (id) => document.getElementById(id)
const send = (msg) => chrome.runtime.sendMessage(msg)

async function loadCurrent() {
  const res = await send({ type: 'FHL_GET_USER' })
  if (res && res.success && res.username) {
    $('cur-user').textContent = '@' + res.username
    const roles = []
    if (res.hasPosting) roles.push('posting')
    if (res.hasActive) roles.push('active')
    $('cur-keys').textContent = roles.join(' + ') + ' key' + (roles.length > 1 ? 's' : '') + ' saved'
    $('in-user').value = res.username
  } else {
    $('cur-user').textContent = 'nothing saved yet'
    $('cur-keys').textContent = ''
  }
}

$('import-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  $('err').textContent = ''
  $('ok').textContent = ''
  const username = $('in-user').value.trim().toLowerCase()
  const posting = $('in-posting').value.trim()
  const active = $('in-active').value.trim()

  if (!/^[a-z0-9.-]{3,16}$/.test(username)) { $('err').textContent = 'Invalid username.'; return }
  if (!posting) { $('err').textContent = 'Posting key is required.'; return }

  const res = await send({ type: 'FHL_IMPORT', username, posting, active })
  if (res && res.success) {
    $('in-posting').value = ''
    $('in-active').value = ''
    const saved = active ? 'posting + active' : 'posting'
    $('ok').textContent = `Saved @${username} (${saved}). You can close this window.`
    loadCurrent()
  } else {
    $('err').textContent = (res && res.message) || 'Import failed.'
  }
})

$('cancel').addEventListener('click', () => window.close())

// Fields are type=password so secrets are never shown; Save clears them on success.
// (Deliberately NOT cleared on blur — you need to switch to KeePassXC to copy the key.)

loadCurrent()
