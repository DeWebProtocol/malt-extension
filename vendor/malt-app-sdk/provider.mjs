// Trusted host adapter. One instance belongs to one authenticated transport
// connection. The host fixes appId/gateway from the sender, never the RPC.
const maxBytes = 1024 * 1024
const maxText = Math.ceil(maxBytes / 3) * 4
const identityKeys = ['gateway', 'tenantId', 'principalId']
const scopeKeys = [...identityKeys, 'appId', 'bucketId']
const validAccess = access => access === 'read' || access === 'write'

function fail(code, message) {
  throw Object.assign(new Error(message), { code })
}

function fields(value, keys, optional = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      (Object.getPrototypeOf(value) !== null && Object.getPrototypeOf(Object.getPrototypeOf(value)) !== null) ||
      keys.some(k => !Object.hasOwn(value, k)) ||
      Object.keys(value).some(k => !keys.includes(k) && !optional.includes(k))) {
    fail('INVALID_REQUEST', 'Unexpected KMS request fields')
  }
}

function identifier(s) {
  if (typeof s !== 'string' || !s || s.length > 512 || s !== s.trim() ||
      s === '.' || s === '..' || /[\x00-\x1f\x7f/\\?#%\uD800-\uDFFF]/u.test(s)) {
    fail('INVALID_REQUEST', 'Invalid scope identifier')
  }
  return s
}

export function canonicalGateway(url) {
  const u = new URL(url)
  if ((u.protocol !== 'https:' && !(u.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(u.hostname))) ||
      u.username || u.password || u.search || u.hash) fail('INVALID_REQUEST', 'A secure Gateway URL is required')
  return u.origin + u.pathname.replace(/\/+$/, '')
}

export function encodeBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length > maxBytes) fail('INVALID_REQUEST', 'Expected at most 1 MiB of bytes')
  let result = ''
  for (let i = 0; i < bytes.length; i += 8192) result += String.fromCharCode(...bytes.subarray(i, i + 8192))
  return btoa(result).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}
export function decodeBytes(s) {
  if (typeof s !== 'string' || s.length > maxText || !/^[a-zA-Z0-9_-]*$/.test(s)) fail('INVALID_REQUEST', 'Invalid byte string')
  const bytes = Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))
  if (encodeBytes(bytes) !== s) fail('INVALID_REQUEST', 'Invalid byte string')
  return bytes
}

// authorize checks the active login, Bucket ACL and per-app grant and returns
// {revision: string}. It must change revision on revoke/regrant. A check never
// prompts. No key handle is part of this protocol.
export function createProvider({ vault, authorize, appId, gateway, ttlMs = 15 * 60_000, now = Date.now }) {
  if (!vault || typeof authorize !== 'function' || !Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new TypeError('Invalid KMS configuration')
  gateway = canonicalGateway(gateway)
  identifier(appId)
  const sessions = new Map()
  let closed = false
  function requireActive() {
    if (closed) fail('DISCONNECTED', 'KMS connection closed')
  }
  function bind(input, accountOnly = false) {
    if (input.gateway !== gateway || (!accountOnly && input.appId !== appId)) fail('SCOPE_MISMATCH', 'Wrong application or Gateway')
    const { tenantId, principalId } = input
    const account = { gateway, tenantId: identifier(tenantId), principalId: identifier(principalId) }
    return Object.freeze(accountOnly ? account : { ...account, bucketId: identifier(input.bucketId), appId })
  }
  function lookup(id, access) {
    requireActive()
    const session = sessions.get(id)
    if (!session || session.expiresAt <= now()) {
      sessions.delete(id)
      fail('SESSION_EXPIRED', 'Open the Bucket again')
    }
    if (!validAccess(access) || (access === 'write' && session.access !== 'write')) fail('ACCESS_DENIED', 'This session is read-only')
    return session
  }
  async function check(id, access) {
    const s = lookup(id, access)
    try {
      const current = await authorize(s.scope, access, { prompt: false })
      if (!current || current.revision !== s.revision) fail('GRANT_REVOKED', 'Bucket permission changed')
      lookup(id, access)
      return s
    } catch (err) {
      sessions.delete(id)
      throw err
    }
  }
  async function request(input) {
    requireActive()
    fields(input, ['method', 'params'])
    const {method, params: p} = structuredClone(input)
    if (method === 'publicKey') {
      fields(p, identityKeys)
      const scope = bind(p, true)
      if (!(await authorize(scope, 'identity', {prompt: false}))) fail('ACCESS_DENIED', 'Sign in first')
      requireActive()
      const key = await vault.publicKey(scope)
      requireActive()
      return key
    }
    if (method === 'open') {
      fields(p, [...scopeKeys, 'access'])
      if (!validAccess(p.access)) fail('INVALID_REQUEST', 'Expected read or write permission')
      const scope = bind(p)
      const grant = await authorize(scope, p.access, {prompt: true})
      requireActive()
      if (typeof grant?.revision !== 'string' || !grant.revision) fail('ACCESS_DENIED', 'No Bucket permission')
      const start = now()
      for (const [id, s] of sessions) if (s.expiresAt <= start) sessions.delete(id)
      if (sessions.size >= 64) fail('TOO_MANY_SESSIONS', 'Too many open Bucket sessions')
      const sessionId = crypto.randomUUID(), expiresAt = start + ttlMs
      sessions.set(sessionId, {scope, access: p.access, expiresAt, revision: grant.revision})
      return {sessionId, expiresAt}
    }
    if (method === 'close') {
      fields(p, ['sessionId'])
      sessions.delete(p.sessionId)
      return null
    }
    if (method === 'check') {
      fields(p, ['sessionId','access'])
      await check(p.sessionId, p.access)
      return true
    }
    if (method === 'signCommit') fields(p, ['sessionId','request'], ['createdAt'])
    else if (method === 'encrypt') fields(p, ['sessionId','plaintext'])
    else if (method === 'decrypt') {
      fields(p, ['sessionId','envelope'])
      fields(p.envelope, ['alg','iv','ciphertext'])
      if (typeof p.envelope.ciphertext !== 'string' || p.envelope.ciphertext.length > maxText + 24) fail('INVALID_REQUEST', 'Invalid ciphertext')
    } else fail('UNSUPPORTED', 'Unknown KMS method')
    const access = method === 'decrypt' ? 'read' : 'write'
    const {scope} = await check(p.sessionId, access)
    if (typeof vault[method] !== 'function') fail('UNSUPPORTED', 'KMS does not support ' + method)
    let result
    if (method === 'signCommit') {
      result = await vault.signCommit(scope, p.request, p.createdAt)
      if (result?.bucket_id !== scope.bucketId || result?.author !== scope.principalId) fail('SCOPE_MISMATCH', 'Invalid signed commit')
    } else if (method === 'encrypt') result = await vault.encrypt(scope, decodeBytes(p.plaintext))
    else result = encodeBytes(await vault.decrypt(scope, p.envelope))
    // A grant may have changed while the user was confirming the operation.
    await check(p.sessionId, access)
    return result
  }
  return Object.freeze({request, disconnect() { closed = true; sessions.clear() }})
}
