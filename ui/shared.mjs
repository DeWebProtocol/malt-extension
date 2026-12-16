export async function send(type, fields = {}) {
  const response = await chrome.runtime.sendMessage({ type, ...fields })
  if (response?.ok !== true) {
    throw new Error(response?.error || 'Could not reach the MALT extension.')
  }
  return response.value
}

export function element(tag, text, className = '') {
  const node = document.createElement(tag)
  node.className = className
  if (text) node.textContent = text
  return node
}

export function describe({ appId, access, gateway, tenantId, principalId, bucketId }) {
  if (appId !== 'unixfs' || !['read', 'write'].includes(access) ||
      ![gateway, tenantId, principalId, bucketId].every(id => typeof id === 'string' && id.trim())) {
    throw new Error('Unknown app or permission scope.')
  }
  return { app: 'UnixFS', level: access === 'write' ? 'Read and write' : 'Read only' }
}

// Names are display hints. Always show the full identifiers from the worker.
export function scopeView({ gateway, tenantId, principalId, bucketId, bucketName, accountName }) {
  const list = element('dl')
  function add(label, id, name) {
    const value = element('dd')
    if (name && name !== id) {
      const text = name.replace(/[\p{Bidi_Control}\p{Cc}]/gu, '').trim()
      if (text) value.append(element('bdi', text))
    }
    value.append(element('span', id, 'mono'))
    list.append(element('dt', label), value)
  }
  if (bucketId) add('Bucket', bucketId, bucketName)
  add('Account', principalId, accountName)
  add('Tenant', tenantId)
  add('Gateway', gateway)
  return list
}

export function showError(error) {
  const alert = document.querySelector('#error')
  alert.hidden = false
  alert.textContent = error.message || 'Something went wrong. Please try again.'
}
