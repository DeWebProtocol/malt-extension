import { describe, element, scopeView, send, showError } from './shared.mjs'
import { defaultOrigin } from '../config.mjs'
import { chooseOrigin, getConfiguredOrigin } from '../gateway.mjs'

const refresh = document.querySelector('#refresh')
const status = document.querySelector('#status')
const grants = document.querySelector('#grants')
const devices = document.querySelector('#devices')
const template = document.querySelector('#grant')
let version = 0

function permissionCard(grant) {
  const { app, level } = describe(grant)
  const card = template.content.firstElementChild.cloneNode(true)
  card.querySelector('.app').textContent = app
  card.querySelector('.access').textContent = level
  card.querySelector('.scope').append(scopeView(grant))
  card.querySelector('.duration').textContent = grant.temporary ? 'Current connection' : 'Remembered'

  const revoke = card.querySelector('[data-revoke]')
  const cancel = card.querySelector('[data-cancel]')
  const confirm = card.querySelector('[data-confirm]')
  function toggle(show) {
    card.querySelector('.confirm').hidden = !show
    revoke.hidden = show
    if (show) cancel.focus()
    else revoke.focus()
  }
  revoke.addEventListener('click', () => toggle(true))
  cancel.addEventListener('click', () => toggle(false))
  confirm.addEventListener('click', () => update(grant))
  return card
}

function deviceCard(device) {
  const details = element('details')
  details.append(element('summary', 'Ed25519 public key'), scopeView(device),
    element('h3', 'Key ID'), element('code', device.id),
    element('h3', 'Public key'), element('code', device.public_key))
  return details
}

async function update(revoke) {
  const request = ++version
  refresh.disabled = true
  document.querySelector('#error').hidden = true
  grants.replaceChildren()
  devices.replaceChildren()
  status.textContent = revoke ? 'Revoking permission…' : 'Loading permissions…'
  try {
    if (revoke) await send('ui.revoke', { grant: revoke })
    const value = await send('ui.list')
    if (version !== request) return
    const cards = value.grants.map(permissionCard)
    grants.replaceChildren(...cards)
    status.textContent = cards.length
      ? (revoke ? 'Permission revoked.' : 'Review access granted through this extension.')
      : 'No permissions yet. Open a Bucket with the extension in MALT Console to grant access.'
    devices.replaceChildren(...(value.devices || []).map(deviceCard))
    if (!devices.childElementCount) devices.append(element('small', 'Sign in to MALT Console to see your device key.'))
  } catch (error) {
    if (version !== request) return
    status.textContent = 'Refresh to check current permissions.'
    showError(error)
  } finally {
    if (version === request) {
      refresh.disabled = false
      if (revoke) refresh.focus()
    }
  }
}

refresh.addEventListener('click', () => update())
update()

const gateway = document.querySelector('#gateway')
const field = gateway.querySelector('#origin')
const saved = gateway.querySelector('#saved')
function displayOrigin(origin) {
  field.value = origin
  document.querySelector('#target').textContent = origin
}
getConfiguredOrigin().then(displayOrigin).catch(showError)
document.querySelector('#open-files').addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('ui/files.html') }).catch(showError)
})
gateway.querySelector('#default').addEventListener('click', () => { field.value = defaultOrigin })
gateway.addEventListener('submit', async event => {
  event.preventDefault()
  const save = gateway.querySelector('[type="submit"]')
  save.disabled = true
  saved.textContent = ''
  try {
    displayOrigin(await chooseOrigin(field.value))
    saved.textContent = 'Gateway saved. Reopen Console to connect.'
    await update()
  } catch (error) {
    saved.textContent = error.message
  } finally {
    save.disabled = false
  }
})
