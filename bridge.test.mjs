import test from 'node:test'
import assert from 'node:assert/strict'
import { setImmediate } from 'node:timers/promises'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { extensionId } from './vendor/malt-app-sdk/extension.mjs'
import { createProvider } from './vendor/malt-app-sdk/provider.mjs'
import { installBridge } from './bridge.mjs'
import { chooseOrigin, getOrigin, parseOrigin } from './gateway.mjs'
import { defaultOrigin as origin } from './config.mjs'

const account = { gateway: origin + '/api', tenantId: 'tenant', principalId: 'alice' }
const scope = { ...account, appId: 'unixfs', bucketId: 'bkt_a', access: 'read' }
const encrypted = { ...account, bucketId: 'bkt_a' }
const event = () => {
  let listener
  return { addListener(fn) { listener = fn }, emit(...args) { return listener(...args) } }
}

function fixture() {
  const user = { tenant_id: 'tenant', principal_id: 'alice', display_name: 'Alice' }
  const bucket = { id: 'bkt_a', tenant_id: 'tenant', state: 'active', role: 'owner', name: 'Archive' }
  const tabs = [], windows = [], requests = [], data = {}
  const sites = new Set([origin + '/*'])
  let approved = true
  const chrome = {
    runtime: {
      id: 'ext', getURL: path => 'chrome-extension://ext/' + path,
      onMessage: event(), onConnectExternal: event()
    },
    storage: {
      onChanged: event(),
      local: {
        async get(k) { return structuredClone(k === null ? data : { [k]: data[k] }) },
        async set(item) {
          Object.assign(data, structuredClone(item))
          chrome.storage.onChanged.emit(item, 'local')
        },
        async remove(key) { delete data[key] }
      }
    },
    permissions: {
      onRemoved: event(),
      async contains({ origins: [pattern] }) { return sites.has(pattern) },
      async request({ origins: [pattern] }) { if (approved) sites.add(pattern); return approved },
      async remove({ origins: [pattern] }) { return sites.delete(pattern) }
    },
    cookies: { onChanged: event() },
    windows: {
      onRemoved: event(),
      async create(args) { windows.push(args); return { id: windows.length } },
      async remove(id) { chrome.windows.onRemoved.emit(id) }
    },
    tabs: { async create(args) { tabs.push(args) } }
  }
  const vault = {
    async publicKey() { return { id: 'key_abc', format: 'ed25519', public_key: 'key' } },
    async signCommit(scope) { return { author: scope.principalId, bucket_id: scope.bucketId } }
  }
  async function fetch(url, options) {
    requests.push({ url, options })
    const body = url.endsWith('/profile') ? { user } : bucket
    return { ok: true, status: 200, async json() { return structuredClone(body) } }
  }
  installBridge({ chrome, vault, createProvider, fetch })

  function connect(sender = {}) {
    const replies = new Map()
    const port = {
      name: 'malt-kms',
      sender: { origin, url: origin + '/buckets', documentId: 'd', frameId: 0, tab: { id: 1 }, ...sender },
      onDisconnect: event(), onMessage: event(), closed: false,
      postMessage(reply) { replies.get(reply.id)(reply) },
      disconnect() { port.closed = true },
      call(method, params = {}) {
        return new Promise(resolve => {
          const id = crypto.randomUUID()
          replies.set(id, resolve)
          port.onMessage.emit({ id, method, params })
        })
      }
    }
    chrome.runtime.onConnectExternal.emit(port)
    return port
  }
  function ui(message, url = chrome.runtime.getURL('ui/popup.html')) {
    return new Promise(resolve => chrome.runtime.onMessage.emit(message, { url, id: 'ext' }, resolve))
  }
  function pending() {
    const { url } = windows.at(-1)
    const id = new URL(url).searchParams.get('id')
    return {
      id, url, details: () => ui({ type: 'ui.pending', id }, url),
      decide: (allow = true, remember = false) => ui({ type: 'ui.decide', id, allow, remember }, url)
    }
  }
  async function open(port, request = scope, remember = false) {
    const response = port.call('open', request)
    await setImmediate()
    assert.equal((await pending().decide(true, remember)).ok, true)
    return (await response).result
  }
  return { user, bucket, windows, tabs, chrome, data, requests, ui, pending, connect, open, sites, vault,
    denyPermission() { approved = false } }
}

test('unpacked extension identity and default Gateway match the app SDK and manifest', async () => {
  const manifest = JSON.parse(await readFile(new URL('./manifest.json', import.meta.url), 'utf8'))
  const id = createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex')
    .slice(0, 32).replace(/./g, c => String.fromCharCode(97 + Number.parseInt(c, 16)))
  assert.equal(id, extensionId)
  assert.deepEqual(manifest.host_permissions, [origin + '/*'])
  assert.equal(manifest.content_scripts, undefined)
  assert.equal(manifest.web_accessible_resources, undefined)
})

test('rejects foreign, opaque, non-Console and embedded senders before any API call', async () => {
  const { connect, requests } = fixture()
  const invalid = [
    { origin: 'https://other.example' }, { origin: 'null' }, { id: 'other-extension' },
    { url: 'blob:' + origin + '/test' }, { url: origin + '/api/content' },
    { url: origin + ':8443/' }, { url: origin + '.other.example/' },
    { tab: { id: -1 } }, { tab: { id: 3, incognito: true } }, { frameId: 1 },
    { documentId: '' }, { documentLifecycle: 'prerender' }
  ].map(connect)
  await setImmediate()
  assert(invalid.every(p => p.closed))
  for (const path of ['/', '/buckets', '/profile', '/bkt_abc/docs/index.html']) {
    assert.equal((await connect({ url: origin + path }).call('ping')).result.name, 'MALT Extension')
  }
  assert.equal(requests.length, 0)
})

test('pins the signed-in account, origin, UnixFS app, Bucket, state and role before prompting', async () => {
  const f = fixture()
  const client = f.connect()
  assert.equal((await client.call('publicKey', account)).result.id, 'key_abc')
  assert.equal((await client.call('open', { ...scope, appId: 'unregistered' })).error.code, 'SCOPE_MISMATCH')
  assert.equal((await client.call('open', { ...scope, gateway: 'https://elsewhere.test' })).error.code, 'SCOPE_MISMATCH')
  assert.equal((await client.call('open', { ...scope, bucketId: '..' })).error.code, 'INVALID_REQUEST')
  assert.equal((await client.call('open', { ...scope, tenantId: 'other' })).error.code, 'ACCOUNT_CHANGED')
  assert.equal((await client.call('open', { ...scope, bucketId: 'bkt_b' })).error.code, 'ACCESS_DENIED')
  f.bucket.role = 'reader'
  assert.equal((await client.call('open', { ...scope, access: 'write' })).error.code, 'ACCESS_DENIED')
  f.bucket.role = 'admin'
  f.bucket.state = 'read_only'
  assert.equal((await client.call('open', { ...scope, access: 'write' })).error.code, 'ACCESS_DENIED')
  f.bucket.state = 'archived'
  assert.equal((await client.call('open', scope)).error.code, 'ACCESS_DENIED')
  assert.equal(f.windows.length, 0)
  for (const { url, options } of f.requests) {
    assert(url.startsWith(origin + '/api/v1/'))
    assert.deepEqual([options.credentials, options.cache, options.redirect], ['include', 'no-store', 'error'])
  }
})

test('temporary permission binds one port, revokes live sessions and never upgrades read to write', async () => {
  const f = fixture(), port = f.connect(), other = f.connect()
  const { sessionId } = await f.open(port)
  const check = { sessionId, access: 'read' }
  assert.equal((await port.call('check', check)).result, true)
  assert.equal((await other.call('check', check)).error.code, 'SESSION_EXPIRED')
  assert.equal((await port.call('signCommit', { sessionId, request: {} })).error.code, 'ACCESS_DENIED')
  const { grants, devices } = (await f.ui({ type: 'ui.list' })).value
  assert.equal(grants[0].temporary, true)
  assert.equal(devices[0].principalId, 'alice')
  assert.deepEqual(f.data, {})
  assert.equal((await f.ui({ type: 'ui.revoke', grant: grants[0] })).ok, true)
  assert.equal((await port.call('check', check)).error.code, 'GRANT_REVOKED')
  assert.equal(f.windows.length, 1)
})

test('remembered approvals work across ports, stale revoke fails, a mid-signature revoke discards the result', async () => {
  const f = fixture(), port = f.connect(), write = { ...scope, access: 'write' }
  await f.open(port, write, true)
  const grant = (await f.ui({ type: 'ui.list' })).value.grants[0]
  assert.equal(grant.temporary, false)
  const session = (await f.connect().call('open', scope)).result
  assert(session.sessionId)
  assert.equal(f.windows.length, 1)
  await f.ui({ type: 'ui.revoke', grant })
  const { sessionId } = await f.open(port, write, true)
  assert.equal((await f.ui({ type: 'ui.revoke', grant })).ok, false)
  const current = (await f.ui({ type: 'ui.list' })).value.grants[0]
  f.vault.signCommit = async () => {
    await f.ui({ type: 'ui.revoke', grant: current })
    return { author: scope.principalId, bucket_id: scope.bucketId }
  }
  assert.equal((await port.call('signCommit', { sessionId, request: {} })).error.code, 'GRANT_REVOKED')
})

test('prompts reveal trusted labels only to approval UI, recheck ACLs and fail closed on dismissal', async () => {
  for (const action of ['deny', 'dismiss', 'archive', 'switch']) {
    const f = fixture(), port = f.connect()
    const response = port.call('open', scope)
    await setImmediate()
    const request = f.pending()
    const { value } = await request.details()
    assert.equal(value.bucketName, f.bucket.name)
    assert.equal(value.accountName, 'Alice')
    assert(value.expiresAt > Date.now())
    assert.equal((await f.ui({ type: 'ui.decide', id: request.id, allow: true, remember: true })).ok, false)
    assert.equal((await port.call('open', scope)).error.code, 'APPROVAL_PENDING')
    if (action === 'dismiss') f.chrome.windows.onRemoved.emit(1)
    else {
      if (action === 'switch') f.user.principal_id = 'bob'
      if (action === 'archive') f.bucket.state = 'archived'
      await request.decide(action !== 'deny', true)
    }
    assert((await response).error)
    assert.deepEqual(f.data, {})
    assert.equal((await request.details()).ok, false)
    assert((await port.call('open', scope)).error)
    assert.equal(f.windows.length, 1)
  }
})

test('only the extension opens encrypted data, with no key or data operations over the external port', async () => {
  const f = fixture(), port = f.connect()
  for (const operation of ['encrypt', 'decrypt', 'ui.list', 'setOrigin']) {
    assert.equal((await port.call(operation)).error.code, 'ACCESS_DENIED')
  }
  assert.equal((await port.call('openEncrypted', encrypted)).error.code, 'ACCESS_DENIED')
  const { sessionId } = await f.open(port)
  for (const mode of ['unknown', null, 'e2ee']) {
    f.bucket.encryption = mode
    assert.equal((await port.call('open', scope)).error.code, 'ACCESS_DENIED')
    if (mode !== 'e2ee') assert.equal((await port.call('openEncrypted', encrypted)).error.code, 'ACCESS_DENIED')
  }
  assert.equal((await port.call('check', { sessionId, access: 'read' })).error.code, 'ACCESS_DENIED')
  assert.equal((await port.call('openEncrypted', { ...encrypted, bucketId: '..' })).error.code, 'ACCESS_DENIED')
  assert.equal((await port.call('openEncrypted', { ...encrypted, principalId: 'bob' })).error.code, 'ACCOUNT_CHANGED')
  assert.equal((await port.call('openEncrypted', encrypted)).result, true)
  assert.deepEqual(f.tabs, [{ url: 'chrome-extension://ext/ui/files.html?bucket=bkt_a' }])
})

test('only trusted HTTPS origin changes grant host access and close old ports', async () => {
  for (const invalid of ['*', 'https://*', 'https://*.org', 'https://a:password@b.test', 'https://a.test/path',
    'https://gateway.example/#foo', 'http://127.0.0.1:3000', 'http://other.test']) {
    assert.throws(() => parseOrigin(invalid))
  }
  const f = fixture(), old = f.connect()
  const next = 'https://mine.example:8443'
  assert.equal(await getOrigin(f.chrome), origin)
  await chooseOrigin(next, f.chrome)
  assert.equal(await getOrigin(f.chrome), next)
  assert(f.sites.has(next + '/*'))
  assert(old.closed)
  const client = f.connect({ origin: next, url: next + '/' })
  assert.equal((await client.call('ping')).result.name, 'MALT Extension')
  const stale = f.connect()
  await setImmediate()
  assert(stale.closed)
  for (const domain of ['unrelated.test', 'gateway.deweb.world']) {
    f.chrome.cookies.onChanged.emit({ cookie: { name: 'malt_session', domain } })
    assert(!client.closed)
  }
  f.chrome.cookies.onChanged.emit({ cookie: { name: 'malt_session', domain: 'mine.example' } })
  assert(client.closed)
  await chooseOrigin(origin, f.chrome)
  assert(!f.sites.has(next + '/*'))
  f.denyPermission()
  await assert.rejects(chooseOrigin(next, f.chrome))
  assert.equal(await getOrigin(f.chrome), origin)
})

test('a disconnect during a persistent approval rolls back the new grant', async () => {
  const f = fixture(), port = f.connect()
  const write = f.chrome.storage.local.set
  f.chrome.storage.local.set = async item => {
    await write(item)
    port.onDisconnect.emit()
  }
  void port.call('open', scope)
  await setImmediate()
  assert.equal((await f.pending().decide(true, true)).ok, false)
  assert(port.closed)
  assert.deepEqual(f.data, {})
})

test('a production build rejects stale HTTP settings and supports an explicit reset', async () => {
  const f = fixture()
  f.data.gatewayOrigin = 'http://127.0.0.1:3000'
  await assert.rejects(getOrigin(f.chrome))
  await chooseOrigin(origin, f.chrome)
  assert.equal(await getOrigin(f.chrome), origin)
})
