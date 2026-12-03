// Fire Hive Login — confirmation prompt for funds-out operations.
// Fetches details from the worker by one-use token. Approve = sign once.
const q = new URLSearchParams(location.search)
const token = q.get('t')

const PAGE_BUILD = typeof window !== 'undefined' ? window.__FHL_BUILD_ID__ : undefined
const PAGE_PROTOCOL = typeof window !== 'undefined' ? window.__FHL_PROTOCOL__ : undefined

async function respond(approved) {
  document.getElementById('approve').disabled = true
  document.getElementById('deny').disabled = true
  if (token) {
    try {
      await chrome.runtime.sendMessage({ type: 'FHL_CONFIRM_RESULT', token, approved })
    } catch {}
  }
  window.close()
}

async function load() {
  if (!token) {
    document.getElementById('reason').textContent = 'Missing confirmation token.'
    document.getElementById('approve').disabled = true
    return
  }
  let res = null
  try {
    res = await chrome.runtime.sendMessage({ type: 'FHL_CONFIRM_DETAILS', token })
  } catch {
    res = null
  }
  if (!res || !res.success) {
    document.getElementById('reason').textContent = 'This confirmation is no longer valid.'
    document.getElementById('approve').disabled = true
    return
  }
  if (PAGE_BUILD && res.buildId && (res.buildId !== PAGE_BUILD || String(res.protocol) !== String(PAGE_PROTOCOL))) {
    document.getElementById('reason').textContent = 'Signer build mismatch — reload Fire Hive Login and retry.'
    document.getElementById('approve').disabled = true
    return
  }
  const banner = document.getElementById('banner')
  const art = document.getElementById('confirm-art')
  const approve = document.getElementById('approve')
  if (res.kind === 'connect') {
    banner.textContent = 'Connect trusted site'
    banner.classList.add('connect')
    art.classList.add('hidden')
    approve.textContent = res.approveLabel || 'Allow site'
  } else {
    banner.textContent = '⚠ Value leaves your account'
    banner.classList.remove('connect')
    art.classList.remove('hidden')
    approve.textContent = res.approveLabel || 'Approve once'
  }
  document.getElementById('origin').textContent = 'Requested by: ' + res.origin
  document.getElementById('reason').textContent = res.reason
  document.getElementById('title').textContent = res.summary.title
  document.getElementById('lines').replaceChildren()
  for (const line of res.summary.lines) {
    const li = document.createElement('li')
    li.textContent = line
    document.getElementById('lines').appendChild(li)
  }
  document.getElementById('raw').textContent = JSON.stringify(res.opRaw, null, 2)
}

document.getElementById('approve').addEventListener('click', () => respond(true))
document.getElementById('deny').addEventListener('click', () => respond(false))
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') respond(false)
  // No Enter-to-approve: an accidental keypress must never move funds.
})
load()
