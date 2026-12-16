// Trusted host only. The session layer authorizes each operation and supplies
// the scope. Never expose the vault or accept a scope from an application.
const utf8 = new TextEncoder()
const pushFields = ['push_id', 'base_root', 'base_commit', 'base_revision', 'candidate_root', 'message']
const algorithm = 'A256GCM'

function encode(data) {
  const bytes = new Uint8Array(data)
  let binary = ''
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192))
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

function decode(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text)) throw new Error('Invalid base64url')
  const raw = atob(text.replaceAll('-', '+').replaceAll('_', '/'))
  const bytes = Uint8Array.from(raw, ch => ch.charCodeAt(0))
  if (encode(bytes) !== text) throw new Error('Invalid base64url')
  return bytes
}

function record(value, allowed) {
  if (!value || typeof value !== 'object' ||
      (Object.getPrototypeOf(value) !== null && Object.getPrototypeOf(Object.getPrototypeOf(value)) !== null) ||
      Reflect.ownKeys(value).some(key => !allowed.includes(key))) {
    throw new Error('Unexpected fields in KMS request')
  }
  return value
}

function identifier(value) {
  if (typeof value !== 'string' || !value || value.trim() !== value || /[\uD800-\uDFFF]/u.test(value)) {
    throw new Error('Expected a non-empty KMS identifier')
  }
  return value
}

function account({ gateway, tenantId, principalId }) {
  return { gateway: identifier(gateway), tenantId: identifier(tenantId), principalId: identifier(principalId) }
}

function bucket(scope) {
  identifier(scope.appId)
  return { ...account(scope), bucketId: identifier(scope.bucketId) }
}

function clientCommit(scope, request, createdAt = Date.now()) {
  const { push_id, base_root = '', base_commit = '', base_revision, candidate_root, message = '' } =
    record(request, pushFields)
  if (utf8.encode(identifier(push_id)).length > 256 ||
      typeof message !== 'string' || message.trim() !== message || /[\uD800-\uDFFF]/u.test(message)) {
    throw new Error('Invalid push ID or message')
  }
  if (!Number.isSafeInteger(base_revision) || base_revision < 0 ||
      (base_revision === 0) !== (base_root === '') || (base_revision === 0) !== (base_commit === '')) {
    throw new Error('Base commit, root and revision must describe one observation')
  }
  if (base_revision > 0) {
    identifier(base_root)
    identifier(base_commit)
  }
  if (typeof createdAt !== 'string' && !Number.isSafeInteger(createdAt)) throw new Error('Invalid commit time')
  const date = new Date(createdAt)
  const year = date.getUTCFullYear()
  if (!(year >= 1 && year <= 9999)) throw new Error('Invalid commit time')
  return {
    signer: 'client', format: 'ed25519', bucket_id: scope.bucketId, author: scope.principalId,
    created_at: date.toISOString(), push_id, base_revision, root: identifier(candidate_root),
    base_root, parents: base_commit ? [base_commit] : [], message
  }
}

// Matches Go nodeapi.Commit.signingBytes for the Console's default-branch
// client pushes. Credential, branch, merge policy and change set are empty.
function signingBytes(c) {
  const fields = [
    'MALT Bucket commit', c.signer, c.format, c.public_key, c.bucket_id, c.author,
    '', String(Date.parse(c.created_at)), c.push_id, '', String(c.base_revision),
    '', c.root, c.base_root, '', c.message, String(c.parents.length), ...c.parents
  ].map(value => utf8.encode(value))
  const body = new Uint8Array(fields.reduce((size, field) => size + 4 + field.length, 0))
  const view = new DataView(body.buffer)
  let offset = 0
  for (const field of fields) {
    view.setUint32(offset, field.length)
    body.set(field, offset + 4)
    offset += 4 + field.length
  }
  return body
}

function selectKey(db, id, candidate) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', candidate ? 'readwrite' : 'readonly')
    const store = tx.objectStore('keys')
    const get = store.get(id)
    get.onsuccess = () => {
      if (candidate && get.result === undefined) store.add(candidate, id)
    }
    tx.oncomplete = () => resolve(get.result ?? candidate)
    tx.onabort = () => reject(tx.error ?? new Error('KMS storage transaction failed'))
  })
}

async function persistentKey(indexedDB, id, generate) {
  const db = await new Promise((resolve, reject) => {
    const open = indexedDB.open('malt-commit-keys', 1)
    open.onupgradeneeded = () => open.result.createObjectStore('keys')
    open.onsuccess = () => resolve(open.result)
    open.onerror = () => reject(open.error)
  })
  try {
    const stored = await selectKey(db, id)
    if (stored) return stored
    if (!generate) throw new Error('Local bucket key is unavailable')
    // Generate outside IndexedDB transactions. Recheck in one read/write
    // transaction so concurrent tabs use the same winner on first use.
    return await selectKey(db, id, await generate())
  } finally {
    db.close()
  }
}

export function createVault({ indexedDB = globalThis.indexedDB, crypto = globalThis.crypto } = {}) {
  const ephemeral = new Map()
  function signingPair({ gateway, tenantId, principalId }) {
    const id = JSON.stringify([gateway, tenantId, principalId])
    const generate = () => crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
    if (indexedDB) return persistentKey(indexedDB, id, generate)
    if (!ephemeral.has(id)) {
      ephemeral.set(id, generate().catch(error => { ephemeral.delete(id); throw error }))
    }
    return ephemeral.get(id)
  }

  async function cipher(scope, iv, create) {
    if (!indexedDB) throw new Error('Bucket encryption requires IndexedDB')
    const { gateway, tenantId, principalId, bucketId } = bucket(scope)
    const id = JSON.stringify(['MALT local bucket encryption', algorithm, gateway, tenantId, principalId, bucketId])
    const generate = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const key = await persistentKey(indexedDB, id, create ? generate : undefined)
    return { key, params: { name: 'AES-GCM', iv, additionalData: utf8.encode(id), tagLength: 128 } }
  }

  return Object.freeze({
    async publicKey(scope) {
      const pair = await signingPair(account(scope))
      const bytes = await crypto.subtle.exportKey('raw', pair.publicKey)
      return {
        format: 'ed25519', public_key: encode(bytes),
        id: 'key_' + encode(await crypto.subtle.digest('SHA-256', bytes))
      }
    },

    async signCommit(scope, request, createdAt) {
      const selected = bucket(scope)
      const commit = clientCommit(selected, request, createdAt)
      const pair = await signingPair(selected)
      commit.public_key = encode(await crypto.subtle.exportKey('raw', pair.publicKey))
      const body = signingBytes(commit)
      const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, body))
      const signed = new Uint8Array(body.length + signature.length)
      signed.set(body)
      signed.set(signature, body.length)
      const id = 'cmt_' + encode(await crypto.subtle.digest('SHA-256', signed))
      return { ...commit, signature: encode(signature), id }
    },

    async encrypt(scope, plaintext) {
      if (!(plaintext instanceof Uint8Array)) throw new Error('Expected plaintext bytes')
      const data = new Uint8Array(plaintext)
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const { key, params } = await cipher(scope, iv, true)
      const ciphertext = await crypto.subtle.encrypt(params, key, data)
      return { alg: algorithm, iv: encode(iv), ciphertext: encode(ciphertext) }
    },

    async decrypt(scope, envelope) {
      const { alg, iv, ciphertext } = record(envelope, ['alg', 'iv', 'ciphertext'])
      if (alg !== algorithm || typeof iv !== 'string' || iv.length !== 16) throw new Error('Invalid bucket envelope')
      const data = decode(ciphertext)
      if (data.length < 16) throw new Error('Invalid bucket ciphertext')
      const { key, params } = await cipher(scope, decode(iv), false)
      return new Uint8Array(await crypto.subtle.decrypt(params, key, data))
    }
  })
}
