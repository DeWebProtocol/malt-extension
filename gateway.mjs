import { defaultOrigin } from './config.mjs'

export function parseOrigin(value) {
  // Require the exact ASCII origin to make the host the user approves
  // unambiguous. Paths, credentials, wildcard patterns and aliases are invalid.
  const text = typeof value === 'string' ? value.trim().replace(/\/$/, '') : ''
  if (text === defaultOrigin) return text
  let url
  try { url = new URL(text) } catch {}
  if (!url || url.protocol !== 'https:' || !url.hostname || url.origin !== text ||
      !/^(?:[a-z0-9.\-]+|\[[a-f0-9:]+\])$/.test(url.hostname) || url.hostname.endsWith('.')) {
    throw new Error('Enter an HTTPS origin such as https://gateway.example.com without a path.')
  }
  return text
}

export async function getConfiguredOrigin(api = chrome) {
  const { gatewayOrigin } = await api.storage.local.get('gatewayOrigin')
  return parseOrigin(gatewayOrigin ?? defaultOrigin)
}

export async function getOrigin(api = chrome) {
  const origin = await getConfiguredOrigin(api)
  if (!await api.permissions.contains({ origins: [origin + '/*'] })) {
    throw new Error('Allow access to this Gateway in the extension settings.')
  }
  return origin
}

// Called directly inside the extension toolbar's user gesture. No background
// or external message exposes this operation to sites.
export async function chooseOrigin(value, api = chrome) {
  const origin = parseOrigin(value)
  const permission = { origins: [origin + '/*'] }
  const granted = origin === defaultOrigin
    ? await api.permissions.contains(permission)
    : await api.permissions.request(permission)
  if (!granted) {
    throw new Error('Site access was denied. Your Gateway has not changed.')
  }
  const { gatewayOrigin } = await api.storage.local.get('gatewayOrigin')
  // A production build must allow an explicit reset of a saved dev URL.
  let previous
  try { previous = parseOrigin(gatewayOrigin ?? defaultOrigin) } catch {}
  if (previous !== origin) {
    await api.storage.local.set({ gatewayOrigin: origin })
    if (previous && previous !== defaultOrigin && new URL(previous).host !== new URL(origin).host) {
      await api.permissions.remove({ origins: [previous + '/*'] })
    }
  }
  return origin
}
