// Fire Hive Login — popup logic
const $ = (id) => document.getElementById(id)
const send = (msg) => chrome.runtime.sendMessage(msg)

function show(state) {
  $('has-keys').classList.toggle('hidden', !state)
  $('no-keys').classList.toggle('hidden', state)
}

async function refresh() {
  const res = await send({ type: 'FHL_GET_USER' })
  if (res && res.success && res.username) {
    show(true)
    $('st-user').textContent = '@' + res.username
    $('st-keys').textContent = res.hasActive
      ? 'posting + active keys on this device'
      : 'posting key only (add the active key for full activities)'
  } else {
    show(false)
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
  const res = await send({ type: 'FHL_IMPORT', username, posting, active })
  if (res && res.success) {
    $('in-posting').value = ''
    $('in-active').value = ''
    $('ok').textContent = 'Saved. Keys are encrypted and bound to this browser profile.'
    refresh()
  } else {
    $('err').textContent = (res && res.message) || 'Import failed.'
  }
})

$('btn-clear').addEventListener('click', async () => {
  if (!confirm('Remove all keys from this browser? You can import again anytime.')) return
  await send({ type: 'FHL_CLEAR' })
  $('ok').textContent = 'Keys wiped.'
  refresh()
})

refresh()
