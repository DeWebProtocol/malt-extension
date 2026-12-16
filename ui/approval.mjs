import { describe, scopeView, send, showError } from './shared.mjs'

const id = new URL(location.href).searchParams.get('id')
const request = document.querySelector('#request')
const loading = document.querySelector('#loading')
const allow = document.querySelector('#allow')
const deny = document.querySelector('#deny')
const remember = document.querySelector('#remember')
const close = document.querySelector('#close')
let expiresAt, timer, keepAlive

function stopTimers() {
  clearTimeout(timer)
  clearInterval(keepAlive)
}

function fail(error) {
  stopTimers()
  loading.hidden = request.hidden = true
  close.hidden = false
  showError(error)
}

function expired() {
  fail(new Error('This request expired. Open the Bucket again to request access.'))
}

async function decide(approved) {
  if (allow.disabled || request.hidden) return
  if (Date.now() >= expiresAt) return expired()
  stopTimers()
  allow.disabled = deny.disabled = remember.disabled = true
  try {
    await send('ui.decide', { id, allow: approved, remember: approved && remember.checked })
    window.close()
  } catch (error) {
    fail(error)
  }
}

async function load() {
  if (!id) throw new Error('Missing access request.')
  const details = await send('ui.pending', { id })
  const { grant, bucketName, accountName, origin } = details
  const { app, level } = describe(grant)
  expiresAt = details.expiresAt
  if (!Number.isSafeInteger(expiresAt) || Date.now() >= expiresAt) return expired()
  document.querySelector('#app').textContent = app
  document.querySelector('#origin').textContent = origin
  document.querySelector('#scope').append(scopeView({ ...grant, bucketName, accountName }))
  document.querySelector('#level').textContent = level
  document.querySelector('#operations').textContent = grant.access === 'write'
    ? 'UnixFS can read and change files and sign commits for this Bucket.'
    : 'UnixFS can read files for this Bucket. It cannot sign changes.'
  timer = setTimeout(expired, expiresAt - Date.now())
  // The pending request lives in the MV3 worker. Keep it awake while the
  // user is reading the prompt, without extending the original deadline.
  keepAlive = setInterval(async () => {
    try {
      await send('ui.pending', { id })
    } catch (error) {
      if (!allow.disabled && !request.hidden) fail(error)
    }
  }, 20_000)
  loading.hidden = true
  allow.disabled = deny.disabled = request.hidden = false
}

allow.addEventListener('click', () => decide(true))
deny.addEventListener('click', () => decide(false))
close.addEventListener('click', () => window.close())
load().catch(fail)
