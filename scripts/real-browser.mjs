import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, verify } from 'node:crypto'
import { once } from 'node:events'
import { cp, mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { rawCID } from '../lib/crypto.mjs'

const live = process.env.MALT_EXTENSION_TEST_PIPE === '1'
if (live) {
  if (process.stdin.isTTY || process.stdout.isTTY) throw new Error('The Gateway harness must pipe stdin and stdout')
  // Playwright protocol logs can contain field values and HTTP headers.
  delete process.env.DEBUG
}
let apiKey = 'api-test'
let input, replies, requestID = 0
const { chromium } = createRequire(import.meta.url)('playwright')
const { values } = parseArgs({ options: { browser: { type: 'string' }, malt: { type: 'string' } } })
const browser = values.browser || process.env.MALT_EXTENSION_TEST_CHROME
const root = fileURLToPath(new URL('..', import.meta.url))
const malt = resolve(values.malt ?? join(root, 'node_modules/@dewebprotocol/malt'))
const modules = new Map()

// Two ports on the same loopback host exercise exact-origin checks. The
// untrusted page also has the SDK and the cookie, just like the Console.
const servers = []
let role = 'reader'
const user = { tenant_id: 'tenant_test', principal_id: 'alice', display_name: 'Alice' }
const encrypted = new Map()
const blocks = new Map()
const manifests = new Map()
const fileName = 'personal-photo.txt'
const folderName = 'Confidential <img>'
const fileBytes = Buffer.from('Private payload 083feb96')
const secrets = [fileName, folderName, fileBytes]
let fixtureFailure

function addBucket(id, name) {
  const bucket = { id, name, tenant_id: user.tenant_id, layout: 'flat-v1', role: 'owner', state: 'active', encryption: 'e2ee' }
  const head = { bucket_id: id, name: 'main', kind: 'main', state: 'open', revision: 0, root: '', commit_id: '' }
  encrypted.set(id, { bucket, head })
  return bucket
}
addBucket('bkt_c', 'Vault')

async function filesAPI(request, reply) {
  assert.equal(request.headers.cookie, undefined)
  const json = value => reply(200, 'application/json', JSON.stringify(value))
  const [resource, id, action, key] = request.url.slice('/api/v1/'.length).split('/')
  if (resource === 'me') return json({ ...user, auth_method: 'api_key' })
  assert.equal(resource, 'buckets')
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  const bytes = Buffer.concat(chunks)
  for (const secret of secrets) {
    assert(!bytes.includes(secret) && !request.url.includes(encodeURIComponent(secret)), 'Plaintext left the extension')
  }
  if (action === 'cas') {
    if (request.method === 'GET') return reply(200, 'application/octet-stream', blocks.get(key))
    const cid = await rawCID(bytes)
    blocks.set(cid, bytes)
    return json({ cid })
  }
  const body = bytes.length ? JSON.parse(bytes) : null
  if (!id) {
    if (!body) return json({ buckets: [...encrypted.values()].map(item => item.bucket) })
    assert.equal(body.encryption, 'e2ee')
    assert.equal(body.layout, 'flat-v1')
    return json(addBucket('bkt_d', body.name))
  }
  const { bucket, head } = encrypted.get(id)
  if (!action) return json(bucket)
  if (action === 'head') return json(head)
  if (action === 'authentication' && key === 'candidates') {
    assert.equal(body.previous || '', head.root || '')
    const manifest = body.state.entries.find(entry => entry.label === btoa('manifest'))
    const cid = manifest.target['/']
    assert(blocks.has(cid))
    manifests.set(body.root, cid)
    return json({ root: body.root })
  }
  if (action === 'encrypted-manifest') return json({ cid: manifests.get(key) })
  assert.equal(action, 'push')
  const commit = body.signed_commit
  assert.equal(commit.bucket_id, id)
  assert.equal(commit.author, user.principal_id)
  assert.equal(commit.base_revision, head.revision)
  assert.equal(commit.base_root, head.root)
  assert(manifests.has(commit.root))
  Object.assign(head, { revision: head.revision + 1, commit_id: commit.id, root: commit.root })
  return json({ status: 'fast_forward', commit, head })
}

// Go handles one JSON line at a time. Read replies in the order requests
// enter stdout, checking each ID before returning the result to Chromium.
async function forward(request, response) {
  const { url, method } = request
  if (!url.startsWith('/api/v1/') || request.headers.authorization !== 'Bearer ' + apiKey) {
    response.writeHead(403).end()
    return
  }
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  const headers = Object.fromEntries(Object.entries(request.headers).map(([name, value]) => [name, String(value)]))
  const body = Buffer.concat(chunks).toString('base64')
  const id = ++requestID
  process.stdout.write(JSON.stringify({ id, method, url, headers, body }) + '\n')
  const reply = JSON.parse((await replies.next()).value)
  if (reply.id !== id) throw new Error('Unexpected Gateway response ID')
  response.writeHead(reply.status, reply.headers)
  response.end(Buffer.from(reply.body || '', 'base64'))
}

async function serve() {
  const server = createServer((request, response) => {
    function reply(status, type, body) {
      response.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' })
      response.end(body)
    }
    if (live) {
      return forward(request, response).catch(() => {
        // Never include the request, credential or pipe contents in logs.
        fixtureFailure = new Error('Gateway pipe failed to return a valid HTTP response')
        if (response.headersSent) response.destroy()
        else reply(502, 'application/json', '{}')
      })
    }
    const url = request.url
    if (modules.has(url)) return reply(200, 'text/javascript', modules.get(url))
    if (url === '/') return reply(200, 'text/html', '<!doctype html><title>Console fixture</title>')
    if (request.headers.authorization === 'Bearer api-test') {
      return filesAPI(request, reply).catch(error => {
        fixtureFailure = error
        reply(500, 'application/json', '{}')
      })
    }
    if (request.headers.cookie !== 'malt_session=test') return reply(401, 'application/json', '{}')
    if (url === '/api/v1/profile') return reply(200, 'application/json', JSON.stringify({ user }))
    if (url === '/api/v1/buckets/bkt_c') return reply(200, 'application/json', JSON.stringify(encrypted.get('bkt_c').bucket))
    if (['/api/v1/buckets/bkt_a', '/api/v1/buckets/bkt_b'].includes(url)) {
      const id = url.split('/').at(-1)
      return reply(200, 'application/json', JSON.stringify({
        id, tenant_id: user.tenant_id, name: id === 'bkt_a' ? 'Notes' : 'Archive',
        role: id === 'bkt_a' ? 'writer' : role, state: 'active'
      }))
    }
    reply(404, 'application/json', '{}')
  })
  servers.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return 'http://127.0.0.1:' + server.address().port
}

async function build(directory, origin) {
  for (const name of ['build.mjs', 'worker.mjs', 'bridge.mjs', 'permissions.mjs', 'manifest.json',
    'gateway.mjs', 'ui', 'lib', 'LICENSE', 'vendor/go-LICENSE']) {
    await cp(join(root, name), join(directory, name), { recursive: true })
  }
  execFileSync(process.execPath, [join(directory, 'build.mjs'), '--origin', origin, '--malt', malt],
    { cwd: directory, timeout: 15_000, stdio: live ? ['ignore', 2, 2] : 'inherit' })
  // Serve the exact same KMS modules as the worker from a clean test build.
  const shared = join(directory, 'dist', 'shared')
  for (const name of await readdir(shared, { recursive: true })) {
    if (name.endsWith('.mjs')) modules.set('/' + name.split(sep).join('/'), await readFile(join(shared, name)))
  }
}

// Verify the fixed test vector against the extension's actual public key,
// independently of the browser's Web Crypto and the SDK serializer.
function checkSignature(commit, key) {
  assert.equal(commit.bucket_id, 'bkt_a')
  assert.equal(commit.author, 'alice')
  assert.equal(commit.public_key, key.public_key)
  const fields = ['MALT Bucket commit', 'client', 'ed25519', key.public_key, 'bkt_a', 'alice', '',
    '1777000123456', 'save', '', '0', '', 'bafkqaaa', '', '', 'First commit', '0']
  const body = Buffer.concat(fields.flatMap(value => {
    const length = Buffer.alloc(4)
    length.writeUInt32BE(Buffer.byteLength(value))
    return [length, Buffer.from(value)]
  }))
  const signature = Buffer.from(commit.signature, 'base64url')
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: key.public_key }
  assert(verify(null, body, { key: jwk, format: 'jwk' }, signature))
  assert.equal(commit.id, 'cmt_' + createHash('sha256').update(body).update(signature).digest('base64url'))
}

// Keep credentials out of Playwright fill logs and assertion messages.
async function enterSecret(tab, selector, secret) {
  await tab.locator(selector).evaluate((input, value) => { input.value = value }, secret)
}

async function exerciseFiles(tab, origin) {
  tab.setDefaultTimeout(25_000)
  const ready = async (failure = false) => {
    await tab.locator('#workspace:not([inert])').waitFor()
    if (fixtureFailure) throw fixtureFailure
    if (await tab.isVisible('#error') !== failure) throw new Error(await tab.textContent('#error') || 'Unexpected success')
  }
  async function click(selector, failure) {
    await tab.click(selector)
    await ready(failure)
  }
  await ready()
  assert.equal(await tab.textContent('#endpoint'), origin)
  await enterSecret(tab, '#token', apiKey)
  await click('#connect')
  assert.equal((await tab.inputValue('#token')).length, 0)
  if (live) {
    await click('#new')
    await tab.fill('#bucket-name', 'mv3-' + crypto.randomUUID())
    await click('#create button.primary')
    assert.match(await tab.textContent('#bucket-id'), /^bkt_[A-Za-z0-9_-]+$/)
  } else {
    assert.equal(await tab.textContent('#bucket-id'), 'bkt_c')
  }
  await click('#generate')
  const recovery = await tab.textContent('#secret')
  assert.equal(recovery.length, 43)
  secrets.push(recovery)
  assert(await tab.isDisabled('#initialize'))
  await tab.check('#saved-key')
  await click('#initialize')
  assert.equal((await tab.textContent('#secret')).length, 0)
  await click('#new-folder')
  await tab.fill('#folder-name', folderName)
  await click('#folder button.primary')
  assert.equal(await tab.locator('#entries img').count(), 0)
  await click('#entries .directory')
  await tab.setInputFiles('#upload', { name: fileName, mimeType: 'text/plain', buffer: fileBytes })
  await ready()
  assert.equal(await tab.locator('#entries bdi').first().textContent(), fileName)
  if (!live) {
    const {head} = encrypted.get('bkt_c')
    const confirmed = {...head}
    head.root = [...manifests.keys()].find(root => root !== head.root)
    await click('#refresh', true)
    assert.match(await tab.textContent('#error'), /Inconsistent main branch/)
    assert.equal(await tab.locator('#entries bdi').first().textContent(), fileName)
    Object.assign(head,confirmed,{revision:confirmed.revision + 1})
    await click('#refresh', true)
    assert.match(await tab.textContent('#error'), /Inconsistent main branch/)
    Object.assign(head,confirmed)
  }
  await click('#refresh')
  await click('#lock')
  assert.equal(await tab.textContent('#entries'), '')
  assert.equal(await tab.isVisible('#generate'), false)
  await tab.fill('#key', 'A'.repeat(43))
  await click('#unlock button', true)
  assert.equal((await tab.inputValue('#key')).length, 0)
  await enterSecret(tab, '#key', recovery)
  await click('#unlock button')
  await click('#entries .directory')
  const [download] = await Promise.all([tab.waitForEvent('download'), click('#entries button:not(.danger)')])
  assert.equal(download.suggestedFilename(), fileName)
  assert.deepEqual(await readFile(await download.path()), fileBytes)
  tab.once('dialog', dialog => dialog.accept())
  await click('#entries .danger')
  assert.equal(await tab.locator('#entries .item').count(), 0)
  await click('#refresh')
  assert.equal(await tab.locator('#entries .item').count(), 0)
  await click('#lock')
  await click('#back')
  if (!live) await exerciseReplay(tab, click, recovery)
  const local = await tab.evaluate(async () => JSON.stringify(await chrome.storage.local.get(null)))
  assert(!local.includes(recovery) && !local.includes(apiKey))
  await tab.click('#disconnect')
  await tab.locator('#login').waitFor()
  assert.equal((await tab.inputValue('#token')).length, 0)
}

async function exerciseReplay(tab, click, recovery) {
  await click('#new')
  await tab.fill('#bucket-name', 'Second vault')
  await click('#create button.primary')
  assert.equal(await tab.textContent('#bucket-id'), 'bkt_d')
  await tab.fill('#key', 'incomplete')
  await click('#unlock button', true)
  assert(await tab.isVisible('#generate'))
  await enterSecret(tab, '#key', recovery)
  await click('#unlock button')
  await click('#lock')
  // Replaying a different Bucket's ciphertext must fail even with the same
  // recovery key and valid CAS digest. The tab never receives another key.
  const previous = encrypted.get('bkt_d').head
  manifests.set(previous.root, manifests.get(encrypted.get('bkt_c').head.root))
  await enterSecret(tab, '#key', recovery)
  await click('#unlock button', true)
  assert.match(await tab.textContent('#error'), /Wrong recovery key or damaged encrypted data/)
}

async function exercise(context, directory, origin, other) {
  context.setDefaultTimeout(8_000)
  const cdp = await context.browser().newBrowserCDPSession()
  const { id } = await cdp.send('Extensions.loadUnpacked', { path: join(directory, 'dist') })
  const ui = 'chrome-extension://' + id + '/ui/'
  const page = context.pages()[0]
  if (live) {
    await page.goto(ui + 'files.html')
    return exerciseFiles(page, origin)
  }
  await context.addCookies([{ name: 'malt_session', value: 'test', url: origin, httpOnly: true, sameSite: 'Lax' }])
  await page.goto(origin)
  const probe = target => target.evaluate(async () => (await import('/kms.mjs')).kms.probeExtension())
  assert.equal(await page.evaluate(async () => (await import('/kms.mjs')).kms.extensionId), id)
  assert.equal(await probe(page), true, 'The trusted page must reach the actual extension')
  const untrusted = await context.newPage()
  await untrusted.goto(other)
  assert.equal(await probe(untrusted), false, 'Another port must be rejected')
  await untrusted.close()
  await page.evaluate(() => { document.body.append(Object.assign(document.createElement('iframe'), { src: '/' })) })
  const frame = await page.locator('iframe').elementHandle().then(handle => handle.contentFrame())
  await frame.waitForURL(origin + '/')
  assert.equal(await probe(frame), false, 'An embedded page must be rejected')

  const key = await page.evaluate(async () => {
    const { kms } = await import('/kms.mjs')
    window.client = kms.connect({ kms: kms.extension({ timeoutMs: 15_000 }),
      gateway: location.origin + '/api', tenantId: 'tenant_test', principalId: 'alice', appId: 'unixfs' })
    window.sessions = {}
    window.push = { push_id: 'save', base_revision: 0, candidate_root: 'bafkqaaa', message: 'First commit' }
    return client.publicKey()
  })
  assert.equal(key.format, 'ed25519')

  async function request(bucketId, access, allow, remember = false) {
    const [prompt] = await Promise.all([
      context.waitForEvent('page'),
      page.evaluate(({ bucketId, access }) => {
        window.decision = client.openBucket(bucketId, { access }).then(session => {
          sessions[bucketId] = session
          return session.access
        }, error => error.code)
      }, { bucketId, access })
    ])
    await prompt.waitForURL(url => url.href.startsWith(ui + 'approval.html?id='))
    await prompt.locator('#allow').waitFor()
    assert.equal(await prompt.textContent('#origin'), origin)
    assert.equal(await prompt.textContent('#app'), 'UnixFS')
    assert.equal(await prompt.textContent('#level'), access === 'write' ? 'Read and write' : 'Read only')
    assert.deepEqual(await prompt.locator('#scope .mono').allTextContents(), [bucketId, 'alice', 'tenant_test', origin + '/api'])
    assert.equal(await prompt.isChecked('#remember'), false)
    if (remember) await prompt.check('#remember')
    await Promise.all([prompt.waitForEvent('close'), prompt.click(allow ? '#allow' : '#deny')])
    assert.equal(await page.evaluate(() => window.decision), allow ? access : 'ACCESS_DENIED')
  }

  await request('bkt_a', 'write', true, true)
  assert.equal(await page.evaluate(() => sessions.bkt_a.check('write')), true)
  checkSignature(await page.evaluate(() => sessions.bkt_a.signCommit(push, 1777000123456)), key)
  assert.equal(await page.evaluate(() => sessions.bkt_a.encrypt(new Uint8Array()).catch(e => e.code)), 'ACCESS_DENIED')
  assert.equal(await page.evaluate(() => sessions.bkt_a.decrypt({}).catch(e => e.code)), 'ACCESS_DENIED')
  await request('bkt_b', 'read', true)
  assert.equal(await page.evaluate(() => sessions.bkt_b.check('read')), true)
  assert.equal(await page.evaluate(() => sessions.bkt_b.signCommit(push).catch(e => e.code)), 'ACCESS_DENIED')
  assert.equal(await page.evaluate(() => sessions.bkt_b.encrypt(new Uint8Array()).catch(e => e.code)), 'ACCESS_DENIED')
  // The Gateway first refuses an upgrade. Once the ACL allows it, the
  // extension must still ask the user and preserve read access on denial.
  assert.equal(await page.evaluate(() => client.openBucket('bkt_b', { access: 'write' }).catch(e => e.code)), 'ACCESS_DENIED')
  role = 'writer'
  await request('bkt_b', 'write', false)
  assert.equal(await page.evaluate(() => sessions.bkt_b.check('read')), true)

  const popup = await context.newPage()
  await popup.goto(ui + 'popup.html')
  const card = popup.locator('[data-grant]').filter({ hasText: 'bkt_a' })
  await card.waitFor()
  assert.equal(await popup.locator('[data-grant]').count(), 2)
  assert.equal(await card.locator('.duration').textContent(), 'Remembered')
  await popup.click('#devices summary')
  assert.deepEqual(await popup.locator('#devices code').allTextContents(), [key.id, key.public_key])
  await card.locator('[data-revoke]').click()
  await card.locator('[data-confirm]').click()
  await popup.getByText('Permission revoked.').waitFor()
  assert.equal(await popup.locator('[data-grant]').count(), 1)
  assert.equal(await page.evaluate(() => sessions.bkt_a.signCommit(push).catch(e => e.code)), 'GRANT_REVOKED')
  assert.equal(await page.evaluate(() => sessions.bkt_b.check('read')), true)
  assert.equal(await page.evaluate(() => client.openEncrypted('bkt_a').catch(e => e.code)), 'ACCESS_DENIED')
  assert.equal(await page.evaluate(() => client.openBucket('bkt_c').catch(e => e.code)), 'ACCESS_DENIED')
  const [tab] = await Promise.all([
    context.waitForEvent('page'), page.evaluate(() => client.openEncrypted('bkt_c'))
  ])
  await tab.waitForURL(ui + 'files.html?bucket=bkt_c')
  await page.evaluate(async () => { await sessions.bkt_b.close(); client.disconnect() })
  await popup.click('#refresh')
  await popup.getByText('No permissions yet.', { exact: false }).waitFor()
  await exerciseFiles(tab, origin)
}

const directory = await mkdtemp(join(tmpdir(), 'malt-extension-'))
let context, timer
try {
  if (live) {
    input = createInterface({ input: process.stdin, terminal: false, crlfDelay: Infinity })
    replies = input[Symbol.asyncIterator]()
    timer = setTimeout(() => input.close(), 15_000)
    apiKey = (await replies.next()).value?.trim()
    clearTimeout(timer)
    if (!apiKey || /\s/.test(apiKey)) throw new Error('Expected a temporary API key on the first input line')
  }
  const origin = await serve()
  const other = live ? undefined : await serve()
  await build(directory, origin)
  context = await chromium.launchPersistentContext(join(directory, 'profile'), {
    ...(browser ? { executablePath: resolve(browser) } : { channel: 'chromium' }),
    headless: true, timeout: 15_000, ignoreDefaultArgs: ['--disable-extensions'],
    args: ['--enable-unsafe-extension-debugging', '--disable-background-networking', '--disable-gpu']
  })
  context.on('requestfailed', req => {
    if (req.url().startsWith(origin + '/api/')) console.error(req.method(),new URL(req.url()).pathname,req.failure()?.errorText)
  })
  await Promise.race([
    exercise(context, directory, origin, other),
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Browser test timed out')), 120_000) })
  ])
  if (live) console.error('MALT Extension Gateway browser test passed')
  else console.log('MALT Extension browser test passed')
} finally {
  clearTimeout(timer)
  if (live) {
    input?.close()
    process.stdin.destroy()
  }
  for (const server of servers) {
    server.close()
    server.closeAllConnections()
  }
  await context?.close()
  await rm(directory, { recursive: true, force: true, maxRetries: 3 })
}
