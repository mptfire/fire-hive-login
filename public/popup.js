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
  // Open directly from the popup — no round-trip through the worker that could be
  // mid-startup when the toolbar popup first appears. The tab, once open, is independent
  // of the popup's lifetime.
  const url = chrome.runtime.getURL('public/import.html')
  try {
    chrome.tabs.create({ url, active: true }, () => {
      if (chrome.runtime.lastError) send({ type: 'FHL_OPEN_IMPORT' })
    })
  } catch {
    send({ type: 'FHL_OPEN_IMPORT' })
  }
}
$('btn-open-import-1').addEventListener('click', openImport)
$('btn-open-import-2').addEventListener('click', openImport)

// Surface any runtime error visibly — never fail silently again.
function reportError(e) {
  const msg = e && e.message ? e.message : String(e)
  let box = document.getElementById('popup-err')
  if (!box) {
    box = document.createElement('div')
    box.id = 'popup-err'
    box.style.cssText = 'color:#fca5a5;font-size:12px;margin-top:10px'
    document.querySelector('main').appendChild(box)
  }
  box.textContent = 'Error: ' + msg
}
window.addEventListener('error', (e) => reportError(e.error || e.message))
window.addEventListener('unhandledrejection', (e) => reportError(e.reason))

$('btn-clear').addEventListener('click', async () => {
  if (!confirm('Remove all keys from this browser? You can import again anytime.')) return
  await send({ type: 'FHL_CLEAR' })
  refresh()
})

// Re-check when the popup regains focus (e.g. after the import window closes).
window.addEventListener('focus', refresh)

refresh()
