import {canonicalGateway, decodeBytes, encodeBytes} from './provider.mjs'
export {createProvider, canonicalGateway} from './provider.mjs'
export {createExtensionProvider, probeExtension, extensionId} from './extension.mjs'
export {createVault} from './kms.mjs'

// The trusted runtime owns this client. Only the scoped facade from
// openBucket() should be used for Bucket work. Do not forward signCommit
// to an untrusted application or give a web page direct vault access.
export function createMalt({provider, gateway, tenantId, principalId, appId}) {
  if (typeof provider?.request !== 'function' || typeof provider.disconnect !== 'function') throw new TypeError('A KMS provider is required')
  const account = Object.freeze({gateway:canonicalGateway(gateway), tenantId, principalId})
  let connected = true
  async function call(method,params) {
    if (!connected) throw new Error('KMS client disconnected')
    const result = await provider.request({method,params})
    if (!connected) throw new Error('KMS client disconnected')
    return result
  }
  return Object.freeze({
    publicKey: () => call('publicKey', account),
    disconnect() {
      if (!connected) return
      connected = false
      provider.disconnect()
    },
    async openEncrypted(bucketId) {
      if (await call('openEncrypted', {...account, bucketId}) !== true) throw new Error('Unable to launch MALT Extension')
    },
    async openBucket(bucketId, {access='read'} = {}) {
      const result = await call('open', {...account, appId, bucketId, access})
      if (!result?.sessionId || !Number.isSafeInteger(result.expiresAt)) throw new Error('Invalid KMS session')
      const {sessionId, expiresAt} = result
      let closed = false
      async function invoke(method, params) {
        if (closed) throw new Error('Bucket session closed')
        const result = await call(method, {sessionId,...params})
        if (closed) throw new Error('Bucket session closed')
        return result
      }
      return Object.freeze({
        bucketId, access, expiresAt,
        async check(required='read') {
          if (await invoke('check', {access:required}) !== true) throw new Error('Bucket permission denied')
          return true
        },
        signCommit: (request, createdAt) => invoke('signCommit', {request, createdAt}),
        encrypt: async plaintext => invoke('encrypt', {plaintext:encodeBytes(plaintext)}),
        decrypt: async envelope => decodeBytes(await invoke('decrypt', {envelope})),
        async close() {
          if (closed) return
          closed = true
          if (connected) await call('close', {sessionId})
        }
      })
    }
  })
}
