import { kms } from './shared/kms.mjs'
import { installBridge } from './bridge.mjs'

installBridge({ chrome, vault: kms.vault(), createHost: kms.host, fetch })
