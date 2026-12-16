const prefix = 'grant:'
const grantKey = s => prefix + JSON.stringify([s.gateway, s.tenantId, s.principalId, s.appId, s.bucketId])
const error = (code, message) => Object.assign(new Error(message), { code })
const denied = () => error('ACCESS_DENIED', 'Bucket access denied')
const expired = () => error('SESSION_EXPIRED', 'Sign in to MALT Console again')
const revoked = () => error('GRANT_REVOKED', 'Bucket permission changed')
const name = value => typeof value === 'string' ? value : ''

// The page can only request a scope. Identity and ACLs are resolved outside
// the page using a fixed Gateway, including at approval time.
export function createPermissions({ chrome, origin, vault, fetch }) {
  const gateway = origin + '/api'
  const local = chrome.storage.local
  const connections = new Set()
  const cooldown = new Map()
  let pending
  let launchAfter = 0
  let writes = Promise.resolve()

  // Compare-and-revoke must not remove a newer grant with the same scope.
  function serial(action) {
    const result = writes.then(action)
    writes = result.catch(() => {})
    return result
  }

  async function read(path) {
    if (!await chrome.permissions.contains({ origins: [origin + '/*'] })) throw denied()
    let response
    try {
      response = await fetch(gateway + '/v1/' + path, {
        credentials: 'include', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(8000)
      })
    } catch {
      throw error('GATEWAY_UNAVAILABLE', 'Could not reach the Gateway')
    }
    if (response.status === 401) throw expired()
    if (!response.ok) throw denied()
    return response.json()
  }

  async function account() {
    const user = (await read('profile'))?.user
    if (!name(user?.tenant_id) || !name(user?.principal_id)) throw expired()
    return { gateway, tenantId: user.tenant_id, principalId: user.principal_id,
      accountName: name(user.display_name) || name(user.username) }
  }

  async function verify(scope, access, encrypted = false) {
    if (scope.gateway !== gateway || (access !== 'identity' && scope.appId !== 'unixfs')) throw denied()
    const identity = await account()
    if (identity.tenantId !== scope.tenantId || identity.principalId !== scope.principalId) {
      throw error('ACCOUNT_CHANGED', 'Console account changed')
    }
    if (access === 'identity') return
    const bucket = await read('buckets/' + encodeURIComponent(scope.bucketId))
    if (!bucket || bucket.id !== scope.bucketId || bucket.tenant_id !== scope.tenantId ||
        (encrypted ? bucket.encryption !== 'e2ee' : bucket.encryption !== undefined && bucket.encryption !== '') ||
        !['active', 'read_only'].includes(bucket.state) ||
        !['reader', 'writer', 'admin', 'owner'].includes(bucket.role) ||
        (access === 'write' && (bucket.state !== 'active' || bucket.role === 'reader'))) {
      throw denied()
    }
    return { accountName: identity.accountName, bucketName: name(bucket.name) }
  }

  function cancel(request, reason = denied()) {
    if (!request || pending !== request) return
    clearTimeout(request.timer)
    pending = undefined
    cooldown.set(request.key, Date.now() + 30_000)
    request.reject(reason)
    if (request.windowId !== undefined) chrome.windows.remove(request.windowId).catch(() => {})
  }

  function onRemoved(windowId) {
    if (pending?.windowId === windowId) cancel(pending)
  }

  function prompt(connection, scope, access, key, labels) {
    for (const [id, until] of cooldown) if (until <= Date.now()) cooldown.delete(id)
    if (cooldown.has(key)) throw denied()
    if (pending) throw error('APPROVAL_PENDING', 'Finish the open MALT permission request first')
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID()
      const details = { grant: { ...scope, access }, ...labels, origin, expiresAt: Date.now() + 90_000 }
      const request = { connection, scope, access, key, details, resolve, reject,
        url: chrome.runtime.getURL('ui/approval.html?id=' + id), id }
      pending = request
      request.timer = setTimeout(() => cancel(request), 90_000)
      chrome.windows.create({ url: request.url, type: 'popup', width: 448, height: 690, focused: true })
        .then(win => {
          if (!Number.isInteger(win?.id)) return cancel(request)
          if (pending !== request) return chrome.windows.remove(win.id).catch(() => {})
          request.windowId = win.id
        }).catch(() => cancel(request))
    })
  }

  async function decide(request, { allow, remember }) {
    if (typeof allow !== 'boolean' || typeof remember !== 'boolean' || request.deciding) throw denied()
    request.deciding = true
    if (!allow) {
      cancel(request)
      return true
    }
    const { connection, scope, access, key } = request
    const active = () => pending === request && connections.has(connection) && Date.now() < request.details.expiresAt
    try {
      const labels = await verify(scope, access)
      const grant = { ...scope, access, ...labels, revision: crypto.randomUUID(), temporary: !remember }
      await serial(async () => {
        if (remember) {
          const previous = (await local.get(key))[key]
          if (!active()) throw denied()
          await local.set({ [key]: grant })
          // A dropped port or closed window while storage was in flight
          // must not create a new persistent permission.
          if (!active()) {
            if (previous) await local.set({ [key]: previous })
            else await local.remove(key)
            throw denied()
          }
          connection.delete(key)
        } else {
          if (!active()) throw denied()
          connection.set(key, grant)
        }
        clearTimeout(request.timer)
        pending = undefined
        request.resolve({ revision: grant.revision })
      })
      return true
    } catch (err) {
      cancel(request, err)
      throw err
    }
  }

  function connect() {
    const temporary = new Map()
    connections.add(temporary)
    return {
      disconnect() {
        connections.delete(temporary)
        temporary.clear()
        if (pending?.connection === temporary) cancel(pending, expired())
      },
      async openEncrypted(params) {
        const { gateway, tenantId, principalId, bucketId } = params
        if (Object.keys(params).length !== 4 || typeof bucketId !== 'string' ||
            !/^bkt_[a-zA-Z0-9_-]{1,508}$/.test(bucketId)) throw denied()
        await verify({ gateway, tenantId, principalId, bucketId, appId: 'unixfs' }, 'read', true)
        if (!connections.has(temporary)) throw expired()
        if (Date.now() < launchAfter) throw error('BUSY', 'An encrypted Bucket is already opening')
        launchAfter = Date.now() + 2000
        // The extension tab rechecks login and permissions on its own.
        // The requesting page receives no port or reference to that tab.
        await chrome.tabs.create({ url: chrome.runtime.getURL('ui/files.html?bucket=' + encodeURIComponent(bucketId)) })
        return true
      },
      async authorize(scope, access, { prompt: mayPrompt }) {
        const labels = await verify(scope, access)
        if (!connections.has(temporary)) throw expired()
        if (access === 'identity') return { revision: 'account' }
        const key = grantKey(scope)
        const grant = await serial(async () => temporary.get(key) ?? (await local.get(key))[key])
        if (!connections.has(temporary)) throw expired()
        if (grant && grantKey(grant) === key && (grant.access === 'write' || grant.access === access)) {
          return { revision: grant.revision }
        }
        if (!mayPrompt) throw revoked()
        return prompt(temporary, scope, access, key, labels)
      }
    }
  }

  async function list() {
    const devices = []
    try {
      const identity = await account()
      devices.push({ ...identity, ...await vault.publicKey(identity) })
    } catch {
      // Revocation must remain available even if signed out or offline.
    }
    return serial(async () => {
      const grants = Object.entries(await local.get(null))
        .filter(([key, grant]) => key.startsWith(prefix) && grant.gateway === gateway)
        .map(([, grant]) => grant)
      for (const connection of connections) grants.push(...connection.values())
      return { grants, devices }
    })
  }

  function revoke(grant) {
    return serial(async () => {
      const key = grantKey(grant)
      if (grant.temporary) {
        const connection = [...connections].find(c => c.get(key)?.revision === grant.revision)
        if (!connection) throw revoked()
        connection.delete(key)
      } else {
        const current = (await local.get(key))[key]
        if (!current || current.revision !== grant.revision) throw revoked()
        await local.remove(key)
      }
      if (pending?.key === key) cancel(pending, revoked())
      return true
    })
  }

  async function handleUI(message, sender) {
    if (sender.id !== chrome.runtime.id) throw denied()
    if (sender.url === chrome.runtime.getURL('ui/popup.html')) {
      if (message?.type === 'ui.list') return list()
      if (message?.type === 'ui.revoke' && name(message.grant?.revision)) return revoke(message.grant)
    }
    const request = pending
    if (request && sender.url === request.url && message?.id === request.id &&
        Date.now() < request.details.expiresAt) {
      if (message.type === 'ui.pending') return request.details
      if (message.type === 'ui.decide') return decide(request, message)
    }
    throw denied()
  }

  return { connect, handleUI, onRemoved }
}
