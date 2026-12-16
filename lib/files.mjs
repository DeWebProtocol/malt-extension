import { createVault } from '../shared/kms.mjs'
import { rawCID, unlockKey } from './crypto.mjs'
import { buildMap } from './map.mjs'
export { generateRecoveryKey } from './crypto.mjs'

const utf8 = new TextEncoder()
const decode = bytes => new TextDecoder('utf-8', {fatal:true}).decode(bytes)
const maxFile = 32 * 1024 * 1024
const maxManifest = 4 * 1024 * 1024
const isCID = value => typeof value === 'string' && /^bafkrei[a-z2-7]{52}$/.test(value)
const isID = value => typeof value === 'string' && /^bkt_[a-zA-Z0-9_-]{1,508}$/.test(value)
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/

function checkEntries(entries) {
  if (!Array.isArray(entries) || entries.length > 4000) throw new Error('The directory limit is 4,000 entries.')
  const paths = new Map(), ids = new Set()
  for (const e of entries) {
    const path = e?.path
    if (typeof path !== 'string' || paths.has(path) || utf8.encode(path).length > 1024 ||
        path.split('/').some(part => !part || part === '.' || part === '..' || /[\\\p{Cc}\p{Bidi_Control}\uD800-\uDFFF]/u.test(part))) {
      throw new Error('Invalid or duplicate path.')
    }
    if (e.kind === 'file') {
      if (!isCID(e.cid) || typeof e.id !== 'string' || !uuid.test(e.id) || ids.has(e.id) ||
          !Number.isSafeInteger(e.size) || e.size < 0 || e.size > maxFile) throw new Error('Invalid file entry.')
      ids.add(e.id)
    } else if (e.kind !== 'dir') throw new Error('Invalid directory entry.')
    paths.set(path,e.kind)
  }
  for (const path of paths.keys()) {
    const i = path.lastIndexOf('/')
    if (i >= 0 && paths.get(path.slice(0,i)) !== 'dir') throw new Error('Missing parent directory.')
  }
}

async function limited(response, limit) {
  const reader = response.body.getReader()
  const parts = []
  let size = 0
  while (true) {
    const {done,value} = await reader.read()
    if (done) break
    size += value.length
    if (size > limit) {
      await reader.cancel()
      throw new Error('Gateway response exceeds size limit.')
    }
    parts.push(value)
  }
  const bytes = new Uint8Array(size)
  let pos = 0
  for (const part of parts) { bytes.set(part,pos); pos += part.length }
  return bytes
}

export async function connect(origin, apiKey) {
  const url = new URL(origin)
  if (url.origin !== origin || !(url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['localhost','127.0.0.1'].includes(url.hostname)))) throw new Error('Invalid Gateway address.')
  if (!apiKey || /\s/.test(apiKey)) throw new Error('Enter an API key for this Gateway.')
  const gateway = origin + '/api'
  const controller = new AbortController()
  const vault = createVault()
  let active
  async function request(path, {body,bytes,signal,limit,method='GET',push=false} = {}) {
    const headers = {Authorization:'Bearer ' + apiKey}
    if (body) headers['Content-Type'] = 'application/json'
    if (bytes) headers['Content-Type'] = 'application/octet-stream'
    if (push) headers['X-Malt-Device-Name'] = 'MALT Extension'
    const response = await fetch(gateway + '/v1/' + path, {
      method, headers, body:bytes ?? JSON.stringify(body), credentials:'omit', cache:'no-store', redirect:'error',
      referrerPolicy:'no-referrer', signal:AbortSignal.any([controller.signal, signal ?? controller.signal, AbortSignal.timeout(60000)])
    })
    if (!response.ok && !(push && response.status === 409)) {
      await response.body?.cancel()
      throw new Error('Gateway request failed (HTTP ' + response.status + '). ' +
        ([401,403].includes(response.status) ? 'Check your API key and permissions.' : 'Check your connection and quota.'))
    }
    const data = await limited(response,limit ?? maxManifest)
    if (limit) return data
    const result = JSON.parse(decode(data))
    if (response.status === 409 && result.status !== 'branched') throw new Error('Write conflict. Refresh before retrying.')
    return result
  }
  const {tenant_id:tenantId, principal_id:principalId, auth_method:method} = await request('me')
  if (!tenantId || !principalId || method !== 'api_key') throw new Error('An authenticated API key is required.')
  function bucket(b) {
    if (!isID(b.id) || b.encryption !== 'e2ee' || b.tenant_id !== tenantId || b.layout !== 'flat-v1' ||
        !['reader','owner','writer','admin'].includes(b.role) || !['active','read_only'].includes(b.state) ||
        typeof b.name !== 'string') throw new Error('Expected an accessible encrypted Bucket.')
    return {id:b.id,name:b.name,role:b.state === 'read_only' ? 'reader' : b.role}
  }
  function validateHead(h,id) {
    if (h?.bucket_id !== id || h.name !== 'main' || h.kind !== 'main' || h.state !== 'open' ||
        !Number.isSafeInteger(h.revision) || h.revision < 0 ||
        (h.revision ? (!h.commit_id || !/^b[a-z2-7]{10,512}$/.test(h.root)) : (h.root || h.commit_id))) {
      throw new Error('Invalid main branch.')
    }
    return h
  }
  async function select(id) {
    if (!isID(id)) throw new Error('Invalid Bucket.')
    const value = bucket(await request('buckets/' + id))
    if (value.id !== id) throw new Error('Unexpected Bucket.')
    return value
  }
  return Object.freeze({
    principalId,
    async list() {
      return (await request('buckets')).buckets.filter(b => b.encryption === 'e2ee' && b.state !== 'archived').map(bucket)
    },
    async create(name) {
      if (!name) throw new Error('Enter a Bucket name.')
      return bucket(await request('buckets',{method:'POST',body:{name,layout:'flat-v1',encryption:'e2ee'}}))
    },
    async isEmpty(id) {
      await select(id)
      return !validateHead(await request('buckets/' + id + '/head'),id).revision
    },
    disconnect() {
      controller.abort()
      active?.lock()
      apiKey = ''
    },
    async unlock(id,secret,{initialize=false} = {}) {
      active?.lock()
      const selected = await select(id)
      let cipher = await unlockKey(secret,tenantId,id)
      secret = ''
      const scope = {gateway,tenantId,principalId,bucketId:id,appId:'encrypted-files'}
      const operation = new AbortController()
      let head, entries = [], busy = false, uncertain = false
      function live() {
        if (!cipher || session !== active || controller.signal.aborted) throw new Error('This Bucket is locked.')
      }
      async function run(fn) {
        live()
        if (busy) throw new Error('Another operation is in progress.')
        busy = true
        try {
          const result = await fn()
          live()
          return result
        } finally { busy = false }
      }
      async function call(path,options) {
        live()
        const result = await request('buckets/' + id + '/' + path,{...options,signal:operation.signal})
        live()
        return result
      }
      async function retrieve(cid,limit) {
        if (!isCID(cid)) throw new Error('Invalid encrypted block CID.')
        const bytes = await call('cas/' + cid,{limit:limit+28})
        if (await rawCID(bytes) !== cid) throw new Error('Encrypted block CID mismatch.')
        return bytes
      }
      async function store(bytes) {
        const cid = await rawCID(bytes)
        if ((await call('cas',{method:'POST',bytes})).cid !== cid) throw new Error('Gateway returned the wrong ciphertext CID.')
        return cid
      }
      async function load(allowEmpty) {
        const next = validateHead(await call('head'),id)
        if (!next.revision) {
          if (!allowEmpty || head) throw new Error('No encrypted directory yet. Generate and back up a new key to initialize it.')
          head = next
          return save([])
        }
        if (allowEmpty) throw new Error('Already initialized. Unlock with the existing recovery key.')
        if (head && (next.revision < head.revision ||
            (next.revision === head.revision && (next.commit_id !== head.commit_id || next.root !== head.root)) ||
            (next.revision > head.revision && next.commit_id === head.commit_id))) {
          throw new Error('Inconsistent main branch. Refresh from a trusted Gateway.')
        }
        const {cid} = await call('encrypted-manifest/' + next.root)
        const plain = await cipher.open('manifest',await retrieve(cid,maxManifest))
        const state = JSON.parse(decode(plain))
        if (state.revision !== next.revision) throw new Error('Encrypted directory revision mismatch.')
        checkEntries(state.entries)
        if ((await buildMap(cid,state.entries)).root !== next.root) throw new Error('Encrypted directory Root mismatch.')
        live()
        entries = state.entries
        head = next
        uncertain = false
      }
      function writable() {
        if (selected.role === 'reader') throw new Error('This Bucket is read-only.')
        if (uncertain) throw new Error('Refresh before submitting more changes.')
      }
      async function save(next) {
        writable()
        checkEntries(next)
        const data = utf8.encode(JSON.stringify({revision:head.revision + 1,entries:next}))
        if (data.length > maxManifest) throw new Error('Directory metadata exceeds 4 MiB.')
        const manifest = await store(await cipher.seal('manifest',data))
        const candidate = await buildMap(manifest,next)
        if (head.root) candidate.previous = head.root
        const receipt = await call('authentication/candidates',{method:'POST',body:candidate})
        if (receipt.root !== candidate.root) throw new Error('Gateway did not store the expected Root.')
        const push = {push_id:crypto.randomUUID(), base_commit:head.commit_id || '', base_root:head.root || '',
          base_revision:head.revision, candidate_root:candidate.root, message:'Update encrypted directory'}
        const signed = await vault.signCommit(scope,push)
        uncertain = true
        const result = await call('push',{method:'POST',body:{...push,signed_commit:signed},push:true})
        if (result.status === 'branched' && result.branch?.commit_id === signed.id && result.branch.root === signed.root) {
          throw new Error('Saved to a conflict branch (' + result.branch.name + '). Main changed. Refresh before continuing.')
        }
        const published = validateHead(result.head,id)
        if (result.status !== 'fast_forward' || published.revision !== head.revision+1 ||
            published.root !== signed.root || published.commit_id !== signed.id || result.commit?.id !== signed.id) {
          throw new Error('Could not confirm publication. Refresh the Bucket.')
        }
        entries = next
        head = published
        uncertain = false
      }
      const session = Object.freeze({
        get entries() {
          live()
          return entries.map(({path,kind,size}) => ({path,kind,size:size ?? 0}))
        },
        lock() {
          cipher = null
          entries = []
          operation.abort()
          if (active === session) active = null
        },
        refresh: () => run(() => load(false)),
        mkdir: path => run(() => save([...entries,{path,kind:'dir'}])),
        remove: path => run(() => {
          if (entries.some(e => e.path.startsWith(path + '/'))) throw new Error('Empty this folder before deleting it.')
          const remaining = entries.filter(e => e.path !== path)
          if (remaining.length === entries.length) throw new Error('Entry not found.')
          return save(remaining)
        }),
        upload: (path,file) => run(async () => {
          writable()
          if (!Number.isSafeInteger(file.size) || file.size < 0 || file.size > maxFile) throw new Error('File exceeds 32 MiB.')
          const fileId = crypto.randomUUID()
          const bytes = await cipher.seal(fileId,new Uint8Array(await file.arrayBuffer()))
          const entry = {path,kind:'file',id:fileId,cid:await rawCID(bytes),size:file.size}
          const next = [...entries,entry]
          checkEntries(next)
          await store(bytes)
          await save(next)
        }),
        download: path => run(async () => {
          const file = entries.find(e => e.path === path && e.kind === 'file')
          if (!file) throw new Error('File not found.')
          const plaintext = await cipher.open(file.id,await retrieve(file.cid,file.size))
          if (plaintext.length !== file.size) throw new Error('Invalid encrypted file size.')
          return plaintext
        })
      })
      active = session
      try {
        await run(() => load(initialize))
        return session
      } catch (err) {
        session.lock()
        throw err
      }
    }
  })
}
