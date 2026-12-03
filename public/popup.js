// Fire Hive Login — popup logic (status + saved-accounts confirmation + logout/login).
const $ = (id) => document.getElementById(id)
const send = (msg) => chrome.runtime.sendMessage(msg)

const CLEAR_DEFAULT = 'Revoke — wipe keys from this browser'
const clearControllers = []

function resetAllClearArms() {
  for (const reset of clearControllers) reset()
}

function wireClearButton(btn) {
  let armed = false
  let timer = null
  const reset = () => {
    armed = false
    if (timer) { clearTimeout(timer); timer = null }
    btn.textContent = CLEAR_DEFAULT
  }
  clearControllers.push(reset)
  // Inline two-step confirm (window.confirm() can auto-close extension popups on Linux).
  btn.addEventListener('click', async () => {
    if (!armed) {
      armed = true
      btn.textContent = 'Click again to confirm wipe'
      timer = setTimeout(reset, 5000)
      return
    }
    reset()
    await send({ type: 'FHL_RESET_VAULT' })
    refresh()
  })
}

function renderBadges(container, res) {
  container.replaceChildren()
  const add = (text, isActive) => {
    const img = document.createElement('img')
    img.className = 'badge-img'
    img.src = isActive ? 'assets/fhl-badge-active.svg' : 'assets/fhl-badge-posting.svg'
    img.alt = text
    container.appendChild(img)
  }
  if (res.hasPosting) add('POSTING', false)
  if (res.hasActive) add('ACTIVE', true)
  if (!res.hasActive) {
    const note = document.createElement('div')
    note.className = 'hint'
    note.textContent = 'Add the active key for transfers / power / Engine ops.'
    container.appendChild(note)
  }
}

function renderSites(origins) {
  const box = $('sites-box')
  const summary = $('sites-summary')
  const list = $('sites-list')
  list.replaceChildren()
  const items = Array.isArray(origins) ? origins : []
  summary.textContent = `Connected sites (${items.length})`
  if (items.length === 0) {
    box.classList.add('hidden')
    return
  }
  box.classList.remove('hidden')
  for (const origin of items) {
    const li = document.createElement('li')
    li.className = 'sites-item'
    const span = document.createElement('span')
    span.className = 'sites-origin'
    span.textContent = origin
    span.title = origin
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'site-remove'
    btn.textContent = 'Remove'
    btn.addEventListener('click', async () => {
      btn.disabled = true
      await send({ type: 'FHL_REMOVE_ORIGIN', origin })
      refresh()
    })
    li.append(span, btn)
    list.appendChild(li)
  }
}

async function refresh() {
  resetAllClearArms()
  const ver = String(window.__FHL_BUILD_ID__ || 'dev').split('+')[0]
  $('build-id').textContent = 'Created by @mypathtofire · v' + ver
  const empty = $('no-keys')
  const saved = $('saved')
  const loggedOut = $('logged-out')
  const broken = $('broken')
  empty.classList.add('hidden'); saved.classList.add('hidden'); loggedOut.classList.add('hidden'); broken.classList.add('hidden')

  let res = null
  try {
    res = await send({ type: 'FHL_GET_USER' })
  } catch (e) {
    reportError(e)
    res = null
  }

  // Build gate: if the answering worker is not this build, say so and offer nothing else.
  if (!res || !res.success || res.buildId !== window.__FHL_BUILD_ID__ || String(res.protocol) !== String(window.__FHL_PROTOCOL__)) {
    empty.classList.remove('hidden')
    $('no-keys').querySelector('.hint').textContent = 'Reload Fire Hive Login on your extensions page (brave://extensions or about:addons), then reopen.'
    $('btn-open-import-1').disabled = true
    return
  }
  $('no-keys').querySelector('.hint').textContent = 'No keys saved on this device yet.'
  $('btn-open-import-1').disabled = false

  if (res.state === 'ready') {
    saved.classList.remove('hidden')
    $('st-user').textContent = '@' + res.username
    const roles = []
    if (res.hasPosting) roles.push('posting')
    if (res.hasActive) roles.push('active')
    $('st-keys').textContent = roles.join(' + ') + ' key' + (roles.length > 1 ? 's' : '') + ' — saved on this device'
    renderBadges($('st-badges'), res)
    renderSites(res.allowedOrigins)
  } else if (res.state === 'logged_out') {
    loggedOut.classList.remove('hidden')
    $('lo-user').textContent = '@' + res.username
    renderBadges($('lo-badges'), res)
  } else if (res.state === 'unreadable') {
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
$('btn-open-import-4').addEventListener('click', openImport)

$('btn-logout').addEventListener('click', async () => {
  await send({ type: 'FHL_LOGOUT' })
  refresh()
})
$('btn-login').addEventListener('click', async () => {
  await send({ type: 'FHL_LOGIN' })
  refresh()
})

wireClearButton($('btn-clear'))
wireClearButton($('btn-clear-lo'))

function reportError(e) {
  const msg = e && e.message ? e.message : String(e)
  let box = document.getElementById('popup-err')
  if (!box) {
    box = document.createElement('div')
    box.id = 'popup-err'
    box.style.cssText = 'color:#ffc1c8;font-size:12px;margin-top:10px'
    document.querySelector('main').appendChild(box)
  }
  box.textContent = 'Error: ' + msg
}
window.addEventListener('error', (e) => reportError(e.error || e.message))
window.addEventListener('unhandledrejection', (e) => reportError(e.reason))

window.addEventListener('focus', refresh)
refresh()
