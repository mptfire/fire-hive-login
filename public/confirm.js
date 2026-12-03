// Fire Hive Login — confirmation prompt for funds-out operations.
// Approve = sign once. There is no "always allow" on purpose.
const q = new URLSearchParams(location.search)
document.getElementById('reason').textContent = q.get('reason') || 'This operation moves value out of your account.'
document.getElementById('op').textContent = q.get('op') || ''

async function respond(approved) {
  // Ask the worker which window this page lives in — robust across browsers.
  const w = await chrome.runtime.sendMessage({ type: 'FHL_GET_WINDOW_ID' })
  const windowId = (w && w.windowId) || (await chrome.windows.getCurrent()).id
  await chrome.runtime.sendMessage({ type: 'FHL_CONFIRM_RESULT', windowId, approved })
  window.close()
}

document.getElementById('approve').addEventListener('click', () => respond(true))
document.getElementById('deny').addEventListener('click', () => respond(false))
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') respond(false)
  // No Enter-to-approve: an accidental keypress must never move funds.
})
