// Encrypted file format. This module and its key are confined to the extension tab.
const utf8 = new TextEncoder()
const base64url = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')

export function generateRecoveryKey() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)))
}

export async function unlockKey(secret, tenant, bucket) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(secret)) throw new Error('Enter a 256-bit MALT recovery key.')
  const raw = Uint8Array.from(atob(secret.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))
  if (base64url(raw) !== secret) throw new Error('Invalid recovery key encoding.')
  const salt = utf8.encode(JSON.stringify(['MALT encrypted Bucket', tenant, bucket]))
  const master = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey'])
  raw.fill(0)
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8.encode('MALT encrypted contents') },
    master, { name: 'AES-GCM', length: 256 }, false, ['encrypt','decrypt']
  )
  function params(id,iv) {
    return { name:'AES-GCM', iv, tagLength:128, additionalData:utf8.encode(JSON.stringify([tenant,bucket,id])) }
  }
  return {
    async seal(id,plaintext) {
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const encrypted = await crypto.subtle.encrypt(params(id,iv), key, plaintext)
      const out = new Uint8Array(12 + encrypted.byteLength)
      out.set(iv)
      out.set(new Uint8Array(encrypted), 12)
      return out
    },
    async open(id,bytes) {
      if (bytes.length < 28) throw new Error('Incomplete ciphertext.')
      try {
        return new Uint8Array(await crypto.subtle.decrypt(params(id,bytes.slice(0,12)), key, bytes.subarray(12)))
      } catch {
        throw new Error('Wrong recovery key or damaged encrypted data.')
      }
    }
  }
}

// CIDv1, raw, sha2-256. This storage profile uses a fixed header.
export async function rawCID(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  let out = 'b', buffer = 0, bits = 0
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567'
  for (const byte of [1, 0x55, 0x12, 32, ...digest]) {
    buffer = (buffer << 8) | byte
    bits += 8
    while (bits >= 5) {
      bits -= 5
      out += alphabet[(buffer >>> bits) & 31]
    }
  }
  return bits ? out + alphabet[(buffer << (5 - bits)) & 31] : out
}
