// Fire Hive Login — popup logic (status + saved-accounts confirmation).
const $ = (id) => document.getElementById(id)
const send = (msg) => chrome.runtime.sendMessage(msg)

function addBadge(text, isActive) {
  const img = document.createElement('img')
  img.className = 'badge-img'
  img.src = isActive ? 'assets/fhl-badge-active.svg' : 'assets/fhl-badge-posting.svg'
  img.alt = text
  $('st-badges').appendChild(img)
}

async function refresh() {
  const res = await send({ type: 'FHL_GET_USER' })
  const empty = $('no-keys')
  const saved = $('saved')
  const broken = $('broken')
  empty.classList.add('hidden'); saved.classList.add('hidden'); broken.classList.add('hidden')

  // Build gate: if the answering worker is not this build, say so and offer nothing else.
  if (!res || !res.success || res.buildId !== window.__FHL_BUILD_ID__ || String(res.protocol) !== String(window.__FHL_PROTOCOL__)) {
    empty.classList.remove('hidden')
    $('no-keys').querySelector('.hint').textContent = 'Reload Fire Hive Login in brave://extensions, then reopen this popup.'
    $('btn-open-import-1').disabled = true
    return
  }
  $('btn-open-import-1').disabled = false

  if (res.state === 'ready') {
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
  } else if (res && res.success && res.state === 'unreadable') {
    broken.classList.remove('hidden')
    $('broken-reason').textContent = res.reason || 'saved keys cannot be read — re-import required'
  } else {
    empty.classList.remove('hidden')
  }
}

function openImport() {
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
$('btn-open-import-3').addEventListener('click', openImport)

$('btn-clear').addEventListener('click', async () => {
  if (!confirm('Remove all keys from this browser? You can import again anytime.')) return
  await send({ type: 'FHL_RESET_VAULT' })
  refresh()
})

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

window.addEventListener('focus', refresh)
refresh()
