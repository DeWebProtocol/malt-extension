// Chromium MV3 external messaging. The add-on pins its own trusted senders.
// No injected globals, events, or wildcard postMessage listeners.
export const extensionId = 'cdlloadfbbdogjkpdckadlancgmnfkpe'

function unavailable(message = 'MALT Extension is unavailable. Check your extension or select the built-in provider.') {
  return Object.assign(new Error(message), {code: 'DISCONNECTED'})
}

export function createExtensionProvider({runtime = globalThis.chrome?.runtime, timeoutMs = 120000} = {}) {
  let port, ended = false
  const pending = new Map()
  function disconnect(reason = unavailable()) {
    if (ended) return
    ended = true
    for (const {reject, timer} of pending.values()) {
      clearTimeout(timer)
      reject(reason)
    }
    pending.clear()
    port?.disconnect()
  }
  function connect() {
    if (ended || !runtime?.connect) throw unavailable()
    if (port) return
    try {
      port = runtime.connect(extensionId, {name:'malt-kms'})
      port.onDisconnect.addListener(() => {
        void runtime.lastError
        disconnect()
      })
      port.onMessage.addListener(reply => {
        const slot = pending.get(reply?.id)
        if (!slot) return
        clearTimeout(slot.timer)
        pending.delete(reply.id)
        if (reply.error) slot.reject(Object.assign(new Error(reply.error.message || 'KMS request failed'), {code:reply.error.code}))
        else if (Object.hasOwn(reply, 'result')) slot.resolve(reply.result)
        else slot.reject(unavailable('Invalid extension response'))
      })
    } catch {
      disconnect()
      throw unavailable()
    }
  }
  return Object.freeze({
    request({method,params}) {
      return new Promise((resolve,reject) => {
        connect()
        const id = crypto.randomUUID()
        const timer = setTimeout(() => disconnect(unavailable('MALT Extension request timed out')), timeoutMs)
        pending.set(id, {resolve, reject, timer})
        try { port.postMessage({id, method, params}) }
        catch { disconnect() }
      })
    },
    disconnect: () => disconnect()
  })
}

export async function probeExtension(options = {}) {
  const provider = createExtensionProvider({timeoutMs: 1800, ...options})
  try {
    const info = await provider.request({method:'ping', params:{}})
    return info?.name === 'MALT Extension'
  } catch {
    return false
  } finally {
    provider.disconnect()
  }
}
