// Fire Hive Login — confirmation prompt for funds-out operations.
// Fetches details from the worker by one-use token. Approve = sign once.
const q = new URLSearchParams(location.search)
const token = q.get('t')

async function respond(approved) {
  await chrome.runtime.sendMessage({ type: 'FHL_CONFIRM_RESULT', approved })
  window.close()
}

async function load() {
  const res = await chrome.runtime.sendMessage({ type: 'FHL_CONFIRM_DETAILS' })
  if (!res || !res.success) {
    document.getElementById('reason').textContent = 'This confirmation is no longer valid.'
    document.getElementById('approve').disabled = true
    return
  }
  document.getElementById('origin').textContent = 'Requested by: ' + res.origin
  document.getElementById('reason').textContent = res.reason
  document.getElementById('title').textContent = res.summary.title
  document.getElementById('lines').innerHTML = ''
  for (const line of res.summary.lines) {
    const li = document.createElement('li')
    li.textContent = line
    document.getElementById('lines').appendChild(li)
  }
  const raw = document.getElementById('raw')
  raw.textContent = JSON.stringify(res.opRaw, null, 2)
  document.getElementById('toggle-raw').addEventListener('click', () => {
    raw.classList.toggle('hidden')
  })
}

document.getElementById('approve').addEventListener('click', () => respond(true))
document.getElementById('deny').addEventListener('click', () => respond(false))
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') respond(false)
  // No Enter-to-approve: an accidental keypress must never move funds.
})
load()
