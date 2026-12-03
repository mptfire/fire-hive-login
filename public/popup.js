// Fire Hive Login — popup logic (status + saved-accounts confirmation).
const $ = (id) => document.getElementById(id)
const send = (msg) => chrome.runtime.sendMessage(msg)

async function refresh() {
  const res = await send({ type: 'FHL_GET_USER' })
  const empty = $('no-keys')
  const saved = $('saved')
  if (res && res.success && res.username) {
    empty.classList.add('hidden')
    saved.classList.remove('hidden')
    $('st-user').textContent = '@' + res.username
    const roles = []
    if (res.hasPosting) roles.push('posting')
    if (res.hasActive) roles.push('active')
    $('st-keys').textContent = roles.join(' + ') + ' key' + (roles.length > 1 ? 's' : '') + ' — saved on this device'
    $('st-badges').innerHTML = ''
    if (res.hasPosting) addBadge('POSTING', false)
    if (res.hasActive) addBadge('ACTIVE', true)
    if (!res.hasActive) {
      const note = document.createElement('div')
      note.className = 'hint'
      note.textContent = 'Add the active key for transfers / power / Engine ops.'
      $('st-badges').appendChild(note)
    }
  } else {
    saved.classList.add('hidden')
    empty.classList.remove('hidden')
  }
}

function addBadge(text, isActive) {
  const b = document.createElement('span')
  b.className = 'badge' + (isActive ? ' active' : '')
  b.textContent = text
  $('st-badges').appendChild(b)
}

function openImport() {
  // Ask the background worker to open the window. The popup may close the instant
  // focus moves — doing this from the worker guarantees the window actually opens
  // and then stays open independently of the popup's lifetime.
  send({ type: 'FHL_OPEN_IMPORT' })
}
$('btn-open-import-1').addEventListener('click', openImport)
$('btn-open-import-2').addEventListener('click', openImport)

$('btn-clear').addEventListener('click', async () => {
  if (!confirm('Remove all keys from this browser? You can import again anytime.')) return
  await send({ type: 'FHL_CLEAR' })
  refresh()
})

// Re-check when the popup regains focus (e.g. after the import window closes).
window.addEventListener('focus', refresh)

refresh()
