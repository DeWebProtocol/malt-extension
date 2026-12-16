import { createVault } from './shared/kms.mjs'
import { createProvider } from './shared/provider.mjs'
import { installBridge } from './bridge.mjs'

installBridge({ chrome, vault: createVault(), createProvider, fetch })
