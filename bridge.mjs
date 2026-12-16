import { createPermissions } from './permissions.mjs'
import { getConfiguredOrigin } from './gateway.mjs'

function accepts(port, origin) {
  const sender = port.sender
  if (port.name !== 'malt-kms' || sender?.id || sender?.origin !== origin ||
      sender.frameId !== 0 || !Number.isInteger(sender.tab?.id) || sender.tab.id < 0 ||
      sender.tab.incognito || typeof sender.documentId !== 'string' || !sender.documentId ||
      (sender.documentLifecycle && sender.documentLifecycle !== 'active')) return false
  // Explicitly reject blob:, filesystem: and opaque document URLs even when
  // Chrome reports an inherited origin. Match the exact port in dev builds.
  if (typeof sender.url !== 'string' || !sender.url.startsWith(origin + '/')) return false
  const path = new URL(sender.url).pathname
  return /^\/(?:(?:profile|buckets)\/?|bkt_[a-zA-Z0-9_-]+(?:\/.*)?)?$/.test(path)
}

function matchesSession(cookie, host) {
  if (cookie.name !== 'malt_session') return false
  const domain = cookie.domain.replace(/^\./, '')
  return host === domain || (!cookie.hostOnly && host.endsWith('.' + domain))
}

function isRecord(obj) {
  return obj && typeof obj === 'object' && !Array.isArray(obj)
}

export function installBridge({ chrome, vault, createProvider, fetch }) {
  const clients = new Set()
  let current
  let generation = 0

  async function context() {
    if (current) return current
    const start = generation
    const origin = await getConfiguredOrigin(chrome)
    if (generation !== start) throw new Error('Gateway changed')
    current ??= { origin, permissions: createPermissions({ chrome, origin, vault, fetch }) }
    return current
  }

  function reset() {
    generation++
    current = undefined
    for (const disconnect of clients) disconnect()
  }

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.gatewayOrigin) reset()
  })
  chrome.permissions.onRemoved.addListener(reset)
  chrome.windows.onRemoved.addListener(id => current?.permissions.onRemoved(id))
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    context().then(({ permissions }) => permissions.handleUI(message, sender)).then(
      value => respond({ ok: true, value }),
      err => respond({ ok: false, error: typeof err?.code === 'string' ? err.message : 'Unable to update permissions' })
    )
    return true
  })

  // Only observe invalidations. No RPC ever accepts or returns cookie data.
  chrome.cookies.onChanged.addListener(({ cookie }) => {
    if (current && matchesSession(cookie, new URL(current.origin).hostname)) reset()
  })

  chrome.runtime.onConnectExternal.addListener(port => {
    let connection, provider
    const inflight = new Set()
    function disconnect() {
      if (!clients.delete(disconnect)) return
      connection?.disconnect()
      provider?.disconnect()
      port.disconnect()
    }
    function respond(reply) {
      if (!clients.has(disconnect)) return
      try { port.postMessage(reply) } catch { disconnect() }
    }
    clients.add(disconnect)
    port.onDisconnect.addListener(disconnect)
    // Register the message listener synchronously. The first request often
    // arrives before Chrome finishes reading the selected Gateway.
    const ready = context().then(async ({ origin, permissions }) => {
      if (!accepts(port, origin) || !await chrome.permissions.contains({ origins: [origin + '/*'] })) {
        return disconnect()
      }
      if (!clients.has(disconnect)) return
      connection = permissions.connect()
      provider = createProvider({ vault, appId: 'unixfs', gateway: origin + '/api', authorize: connection.authorize })
    }).catch(disconnect)
    port.onMessage.addListener(async message => {
      await ready
      if (!clients.has(disconnect)) return
      const id = message?.id
      if (!isRecord(message) || typeof id !== 'string' || !id || id.length > 128 || inflight.has(id)) {
        return disconnect()
      }
      const { method, params } = message
      if (typeof method !== 'string' || method.length > 32 || !isRecord(params) ||
          Object.keys(message).length !== 3 || JSON.stringify(message).length > 2 * 1024 * 1024) {
        return respond({ id, error: { code: 'INVALID_REQUEST', message: 'Invalid MALT request' } })
      }
      if (inflight.size >= 16) {
        return respond({ id, error: { code: 'BUSY', message: 'Too many active MALT requests' } })
      }
      inflight.add(id)
      try {
        let result
        if (method === 'ping') result = { name: 'MALT Extension' }
        else if (method === 'openEncrypted') result = await connection.openEncrypted(params)
        else if (['publicKey', 'open', 'check', 'close', 'signCommit'].includes(method)) {
          result = await provider.request({ method, params })
        } else {
          return respond({ id, error: { code: 'ACCESS_DENIED', message: 'This operation is unavailable to web pages' } })
        }
        respond({ id, result })
      } catch (err) {
        const error = typeof err?.code === 'string' && /^[A-Z_]+$/.test(err.code)
          ? { code: err.code, message: err.message }
          : { code: 'KMS_ERROR', message: 'MALT operation failed' }
        respond({ id, error })
      } finally {
        inflight.delete(id)
      }
    })
  })
}
