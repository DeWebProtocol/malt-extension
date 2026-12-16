import { mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const root = fileURLToPath(new URL('.', import.meta.url))
const { values } = parseArgs({ options: { origin: { type: 'string' }, malt: { type: 'string' } } })
const malt = resolve(values.malt ?? resolve(root, 'node_modules/@dewebprotocol/malt'))
const manifest = JSON.parse(await readFile(resolve(root, 'manifest.json'), 'utf8'))
const production = new URL(manifest.host_permissions[0]).origin
const origin = values.origin ?? production

if (values.origin !== undefined) {
  const url = new URL(origin)
  if (!['http:', 'https:'].includes(url.protocol) || !['localhost', '127.0.0.1'].includes(url.hostname) ||
      !url.port || url.origin !== origin) {
    throw new TypeError('--origin requires a single loopback HTTP(S) origin with an explicit non-default port')
  }
  manifest.name += ' (development)'
  manifest.host_permissions = [origin + '/*']
  if (url.protocol === 'http:') {
    manifest.externally_connectable.matches.push(origin + '/*')
    const csp = manifest.content_security_policy
    csp.extension_pages = csp.extension_pages.replace('https:;', 'https: ' + origin + ';')
  }
}

// Read the full allowlist before writing anything. No tests, dev dependencies
// or arbitrary SDK files are shipped in the extension.
const files = new Map([
  ['config.mjs', 'export const defaultOrigin = ' + JSON.stringify(origin) + '\n'],
  ['manifest.json', JSON.stringify(manifest, null, 2) + '\n']
])
// Chromium's extension worker loads local ES modules. Preserve the relative
// imports of the package's KMS entry point, using the same pin as the writer.
for (const name of ['kms.mjs', 'scope.mjs', 'kms/host.mjs', 'kms/vault.mjs', 'kms/client.mjs', 'kms/extension.mjs']) {
  files.set('shared/' + name, await readFile(resolve(malt, 'src', name)))
}
files.set('shared/LICENSE', await readFile(resolve(malt, 'LICENSE-APACHE')))
for (const path of [
  'LICENSE', 'vendor/go-LICENSE',
  'worker.mjs', 'bridge.mjs', 'permissions.mjs', 'gateway.mjs',
  'ui/approval.html', 'ui/approval.mjs', 'ui/popup.html', 'ui/popup.mjs',
  'ui/extension.css', 'ui/mark.svg', 'ui/shared.mjs',
  'ui/files.html', 'ui/files.css', 'ui/files.mjs',
  'lib/crypto.mjs', 'lib/files.mjs', 'lib/map.mjs'
]) files.set(path, await readFile(resolve(root, path)))

const writer = resolve(malt, 'assets/writer')
const hashes = (await readFile(resolve(writer, 'SHA256SUMS'), 'utf8')).split(/\r?\n/)
for (const name of [
  'malt-writer-kzg.wasm', 'malt-writer-worker.mjs', 'malt-writer-workers.mjs',
  'wasm_exec.js', 'PROVENANCE.json'
]) {
  const bytes = await readFile(resolve(writer, name))
  const digest = createHash('sha256').update(bytes).digest('hex')
  if (!hashes.includes(digest + '  ' + name)) throw new Error('Writer checksum mismatch for ' + name)
  files.set('writer/' + name, bytes)
}
files.set('writer/writer.mjs', await readFile(resolve(malt, 'src/writer.mjs')))
files.set('writer/LICENSE', await readFile(resolve(malt, 'LICENSE')))

const dist = resolve(root, 'dist')
for (const dir of ['shared/kms', 'ui', 'lib', 'writer', 'vendor']) await mkdir(resolve(dist, dir), { recursive: true })
// An unpacked extension can be rebuilt in place. Drop obsolete generated
// modules after the new inputs have all passed validation.
for (const dir of ['shared', 'shared/kms']) {
  for (const entry of await readdir(resolve(dist, dir), { withFileTypes: true })) {
    const path = dir + '/' + entry.name
    if (entry.isFile() && path.endsWith('.mjs') && !files.has(path)) await unlink(resolve(dist, path))
  }
}
for (const [path, bytes] of files) await writeFile(resolve(dist, path), bytes)
console.log('Built', manifest.name, 'for', origin, 'in', dist)
