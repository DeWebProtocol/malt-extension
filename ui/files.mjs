import { getOrigin } from '../gateway.mjs'
import { connect, generateRecoveryKey } from '../lib/files.mjs'
import { element, showError } from './shared.mjs'

const $ = id => document.getElementById(id)
const workspace = $('workspace')
const downloads = new Set()
let origin, client, selected, session, disposed = false
let directory = ''

// Render names as isolated text. Make invisible controls visible, including
// direction overrides that could conceal a downloaded file's extension.
function label(text) {
  return text.replace(/[\p{Bidi_Control}\p{Cc}]/gu, c => '\\u' + c.codePointAt(0).toString(16).padStart(4, '0'))
}

function button(title, action, style) {
  const control = element('button', '', style)
  control.append(element('bdi', label(title)))
  control.addEventListener('click', action)
  return control
}

function run(message, action) {
  if (workspace.inert || disposed) return
  workspace.inert = true
  $('progress').textContent = message
  $('error').hidden = true
  Promise.resolve().then(action).catch(error => {
    if (disposed) return
    showError(error)
    $('error').scrollIntoView({ block: 'nearest' })
  }).finally(() => {
    $('progress').textContent = ''
    workspace.inert = false
  })
}

function submit(id, message, action) {
  $(id).addEventListener('submit', event => {
    event.preventDefault()
    run(message, action)
  })
}

function backup(key = '') {
  $('secret').textContent = key
  $('key').value = ''
  $('saved-key').checked = false
  $('initialize').disabled = true
  $('unlock').hidden = !!key
  $('backup').hidden = !key
  $('setup').hidden = true
}

function setup(empty) {
  $('setup').hidden = !empty
  $('unlock').querySelector('button').textContent = empty ? 'Initialize with this key' : 'Unlock'
}

function lock() {
  session?.lock()
  session = undefined
  backup()
  for (const url of downloads) URL.revokeObjectURL(url)
  downloads.clear()
  $('entries').replaceChildren()
  $('path').replaceChildren()
  $('limits').textContent = ''
  $('upload').value = ''
  $('folder').reset()
  $('folder').hidden = true
  $('files').hidden = $('lock').hidden = true
  $('access').hidden = $('back').hidden = false
  setup(false)
}

function disconnect() {
  disposed = true
  lock()
  client?.disconnect()
  client = undefined
  $('token').value = ''
  $('workspace').hidden = true
}

function restart() {
  disconnect()
  location.reload()
}

$('disconnect').onclick = restart
window.addEventListener('pagehide', disconnect)
window.addEventListener('pageshow', e => { if (e.persisted) location.reload() })
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.gatewayOrigin) restart()
})
chrome.permissions.onRemoved.addListener(restart)

async function select(bucket) {
  const empty = await client.isEmpty(bucket.id)
  if (empty && bucket.role === 'reader') throw new Error('A writer needs to initialize this Bucket first.')
  selected = bucket
  $('bucket').textContent = label(bucket.name)
  $('bucket-id').textContent = bucket.id
  $('picker').hidden = true
  $('selected').hidden = false
  setup(empty)
  $('error').hidden = true
}

async function list(preselect) {
  $('create').hidden = true
  $('picker').hidden = false
  $('selected').hidden = true
  $('buckets').replaceChildren()
  const buckets = await client.list()
  for (const bucket of buckets) {
    const item = element('div', '', 'item')
    const text = element('div')
    text.append(element('bdi', label(bucket.name)), element('span', bucket.id, 'mono'))
    item.append(text, element('small', bucket.role), button('Open', () => run('Checking Bucket…', () => select(bucket))))
    $('buckets').append(item)
  }
  if (!buckets.length) $('buckets').append(element('p', 'Create an encrypted Bucket to get started.'))
  if (preselect) {
    const bucket = buckets.find(item => item.id === preselect)
    if (!bucket) throw new Error('The requested encrypted Bucket is unavailable for this account.')
    await select(bucket)
  }
}

submit('login', 'Connecting…', async () => {
  const token = $('token').value.trim()
  $('token').value = ''
  const connection = await connect(origin, token)
  if (disposed) return connection.disconnect()
  client = connection
  $('login').hidden = true
  $('account').textContent = label(client.principalId)
  $('identity').hidden = false
  await list(new URL(location.href).searchParams.get('bucket'))
})

$('reload').onclick = () => run('Loading Buckets…', () => list())
$('new').onclick = () => {
  $('create').hidden = false
  $('bucket-name').focus()
}
$('cancel-create').onclick = () => { $('create').hidden = true }
submit('create', 'Creating encrypted Bucket…', async () => {
  const bucket = await client.create($('bucket-name').value.trim())
  $('create').reset()
  $('create').hidden = true
  await select(bucket)
})
$('back').onclick = () => {
  lock()
  run('Loading Buckets…', () => list())
}
$('lock').onclick = () => {
  lock()
  $('error').hidden = true
}

$('generate').onclick = () => run('Generating recovery key…', () => backup(generateRecoveryKey()))
$('discard').onclick = () => {
  backup()
  setup(true)
}
$('saved-key').onchange = () => { $('initialize').disabled = !$('saved-key').checked }
submit('backup', 'Initializing encrypted directory…', () => {
  if (!$('saved-key').checked) throw new Error('Back up your key first.')
  return unlock($('secret').textContent, true)
})
submit('unlock', 'Unlocking Bucket…', () => unlock($('key').value.trim(), !$('setup').hidden))

async function unlock(key, initialize) {
  backup()
  setup(false)
  let opened
  try {
    opened = await client.unlock(selected.id, key, { initialize })
  } catch (error) {
    // A failed first write may already have been published. Recheck the
    // head before offering to initialize with a different key.
    if (initialize && !disposed) setup(await client.isEmpty(selected.id).catch(() => false))
    throw error
  }
  if (disposed) return opened.lock()
  session = opened
  $('files').hidden = $('lock').hidden = false
  $('access').hidden = $('back').hidden = true
  $('choose').hidden = $('new-folder').hidden = selected.role === 'reader'
  render('')
}

function render(path) {
  const entries = session.entries
  directory = path
  while (directory && !entries.some(e => e.path === directory && e.kind === 'dir')) {
    directory = directory.split('/').slice(0, -1).join('/')
  }
  $('folder').hidden = true
  $('folder').reset()
  $('path').replaceChildren(button('Files', () => render('')))
  const parts = directory ? directory.split('/') : []
  parts.forEach((part, index) => {
    $('path').append(' / ', button(part, () => render(parts.slice(0, index + 1).join('/'))))
  })
  $('limits').textContent = entries.length + ' of 4,000 entries · 32 MiB per file'
  const prefix = directory ? directory + '/' : ''
  const children = entries.filter(e => e.path.startsWith(prefix) && !e.path.slice(prefix.length).includes('/'))
  children.sort((a, b) => a.kind.localeCompare(b.kind) || a.path.localeCompare(b.path))
  const list = $('entries')
  list.replaceChildren()
  if (!children.length) list.append(element('p', 'This folder is empty.'))
  for (const entry of children) {
    const item = element('div', '', 'item')
    const name = entry.path.slice(prefix.length)
    if (entry.kind === 'dir') {
      item.append(button(name, () => render(entry.path), 'directory'))
    } else {
      item.append(element('bdi', label(name)), element('small', entry.size.toLocaleString() + ' B'),
        button('Download', () => run('Decrypting file…', () => download(entry.path, name))))
    }
    if (selected.role !== 'reader') item.append(button('Delete', () => {
      if (confirm('Delete “' + label(entry.path) + '” from this Bucket?')) {
        run('Deleting…', async () => { await session.remove(entry.path); render(directory) })
      }
    }, 'danger'))
    list.append(item)
  }
}

async function download(path, name) {
  const active = session
  const data = await active.download(path)
  if (active !== session) return
  const url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }))
  downloads.add(url)
  const link = element('a')
  link.href = url
  link.download = label(name).replace(/[\\/:*?"<>|]/g, '_')
  link.click()
  setTimeout(() => { if (downloads.delete(url)) URL.revokeObjectURL(url) }, 30_000)
}

function child(name) {
  if (!name || name === '.' || name === '..' || /[\\/]/.test(name)) throw new Error('Enter a single file or folder name.')
  const path = directory ? directory + '/' + name : name
  if (session.entries.some(e => e.path === path)) throw new Error('That name is already in use. Choose another name.')
  return path
}

$('refresh').onclick = () => run('Refreshing encrypted directory…', async () => {
  await session.refresh()
  render(directory)
})
$('new-folder').onclick = () => {
  $('folder').hidden = false
  $('folder-name').focus()
}
$('cancel-folder').onclick = () => { $('folder').hidden = true }
submit('folder', 'Creating folder…', async () => {
  await session.mkdir(child($('folder-name').value.trim()))
  render(directory)
})
$('choose').onclick = () => $('upload').click()
$('upload').onchange = () => {
  const file = $('upload').files[0]
  $('upload').value = ''
  if (file) run('Encrypting and uploading…', async () => {
    if (file.size > 32 * 1024 * 1024) throw new Error('Choose a file up to 32 MiB.')
    await session.upload(child(file.name), file)
    render(directory)
  })
}

run('Checking Gateway…', async () => {
  origin = await getOrigin()
  $('endpoint').textContent = origin
  $('connect').disabled = false
})
