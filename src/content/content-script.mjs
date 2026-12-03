// Fire Hive Login — isolated-world content script.
// Relays page-world requests to the service worker. Never sees key material.
;(() => {
  const s = document.createElement('script')
  s.src = chrome.runtime.getURL('content/page-bridge.js')
  s.onload = () => s.remove()
  ;(document.head || document.documentElement).appendChild(s)

  window.addEventListener('message', (ev) => {
    if (ev.source !== window || !ev.data || !ev.data.__fhl || ev.data.kind !== 'request') return
    const { id, payload } = ev.data
    const type = payload.kind === 'buffer' ? 'FHL_SIGN_BUFFER' : 'FHL_SIGN'
    const body = payload.kind === 'buffer'
      ? { type, message: payload.message, authority: payload.authority }
      : { type, op: payload.op }

    try {
      chrome.runtime.sendMessage(body, (res) => {
        window.postMessage({ __fhl: true, kind: 'response', id, res: res || { success: false, message: 'no response' } }, '*')
      })
    } catch (e) {
      window.postMessage({ __fhl: true, kind: 'response', id, res: { success: false, message: String(e && e.message || e) } }, '*')
    }
  })
})()
