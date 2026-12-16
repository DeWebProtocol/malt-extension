# MALT Extension

MALT Extension provides device signatures for UnixFS in the MALT Console
and a separate encrypted file manager in a Chromium extension tab.

## Build and install

Use Node.js 24, npm and Chromium 137 or later. The extension uses
[Ed25519 in Web Crypto](https://developer.chrome.com/release-notes/137).
From this repository, run

```sh
npm ci --ignore-scripts
npm run build
npm test
```

Open `chrome://extensions`, enable **Developer mode**, choose **Load
unpacked** and select `dist/`. Pin the toolbar action. The development
extension ID is `cdlloadfbbdogjkpdckadlancgmnfkpe`. The checked-in
manifest key is a public identifier for unpacked builds. A store release
requires verifying the store-assigned ID against the Console SDK.

## Configure the Gateway

Before deployment, explicitly add
`chrome-extension://cdlloadfbbdogjkpdckadlancgmnfkpe` to the Gateway's
`cors_origins` array or its comma-separated
`GATEWAY_CORS_ALLOWED_ORIGINS` environment setting. Retain the existing
Console origins and omit the trailing slash on the extension origin.
Apply this setting to each Gateway the extension will use. The Gateway
checks the HTTP Origin header independently of browser host permissions
and returns HTTP 403 for an unlisted origin.

The initial Console is `https://gateway.deweb.world`. To change it, open
the extension, expand **Gateway settings**, enter the exact HTTPS origin
without a path and choose **Save Gateway**. Review the browser site
permission prompt. The API must be served at `/api` on that origin.
Switching Gateways disconnects Console sessions and locks encrypted tabs.
Each Gateway has separate keys and remembered permissions.

## UnixFS in Console

1. Sign in to the selected Console and choose the extension provider.
2. Open an ordinary Bucket and check the account, tenant, Bucket ID,
   application and requested access in the extension's approval window.
3. Approve the current connection or choose to remember the grant. A read
   grant cannot sign. A write grant also permits reads. Closing the window
   cancels the request. A denied scope has a 30-second cooldown.
4. Use the toolbar to view the signed-in account's device public key and
   revoke individual grants. Revocation invalidates sessions using the
   affected grant. Remembered permissions survive a browser restart.

The Gateway login and Bucket role control server access. The extension
checks both independently before granting access and on each session
check. The SDK checks again after signing. Web Crypto stores the local
non-extractable device signing key in extension IndexedDB, scoped by
Gateway, tenant and principal. A signature identifies that key. The signing flow
does not require a hardware token or per-signature PIN.

## Encrypted files

Choose **Open encrypted files** in the extension. Check the Gateway
address in the extension tab before entering an API key. An encrypted
Bucket opened from Console is preselected after this separate sign-in.
Use an existing account API key or ask the deployment operator to issue
one. The Console login cookie does not unlock files. Keep the API key and
the Bucket recovery key separate. Never enter an operator token here.

- Create an encrypted Bucket or select an existing one. For a new Bucket,
  generate a recovery key and save it securely before initialization.
  **Losing the recovery key can make the files unrecoverable.**
- Unlock an initialized Bucket with its recovery key. Use the file manager
  to create folders, upload, download or delete files. Current limits are
  32 MiB per file, 4,000 entries and 4 MiB for the directory manifest.
- Locking closes the Bucket. Disconnecting or closing the tab ends the
  API-key session. Downloaded files remain on disk in plaintext.
- If another writer advanced main and the Gateway saved a conflict
  branch, record the branch name and refresh before making further changes.

The extension derives an AES-GCM key from the recovery secret with HKDF
and tenant and Bucket context. File names and paths live inside an
encrypted manifest. The Gateway can still see account and Bucket metadata,
ciphertext sizes, opaque file identifiers and version activity. The
extension validates ciphertext CIDs and rebuilds the KZG Map locally to
check the reported Root. This check alone cannot establish that an
untrusted Gateway served the latest version to a fresh client.

## Connection and trust boundaries

The extension registers no content scripts and exposes no web-accessible
resources. The service worker accepts `malt-kms` ports only from an active
top-level Console document at the selected origin and a recognized route.
The manifest permits HTTPS connection attempts to support user-selected
hosts. The worker checks sender metadata and the selected host permission
before it responds. Only the extension settings UI can select a host.

Treat every script executing in the trusted top-level Console document
as UnixFS code. Any such script can request the same granted signatures.
Serve untrusted HTML and applications on isolated origins. Keep the
Console free of third-party scripts that should lack those privileges.

Messages have the form `{id, method, params}` and receive either
`{id, result}` or `{id, error: {code, message}}`. External callers may
use `ping`, `publicKey`, `open`, `check`, `signCommit` and `close` for
ordinary Buckets. A session belongs to one port. Its grant binds Gateway,
tenant, principal, UnixFS, Bucket and access level. Each new approval gets
a new revision. Closing a port drops temporary permissions. Changes to
the selected Gateway's `malt_session` cookie disconnect existing ports.

The separate `openEncrypted` method checks the account, Bucket access
and `encryption: "e2ee"` before opening an extension tab. It returns
only `true` upon success. Pages cannot invoke encryption or decryption,
sign for encrypted Buckets, supply keys or receive file contents through
this bridge. Encrypted file operations use the tab's API key with browser
cookies omitted. Private keys and recovery keys stay inside the extension.

## Development and checks

The default build uses the vendored MALT app SDK and the exact
`@dewebprotocol/malt` tarball in `package-lock.json`. The build checks
the writer assets against the package checksums and copies the KZG writer,
its provenance and licenses. The dependency and SDK paths can be
overridden for local development. A development build can also select one
loopback origin with an explicit non-default port.

```sh
node build.mjs --sdk ../malt-app-sdk --malt ../gateway/console/node_modules/@dewebprotocol/malt --origin http://127.0.0.1:8123
```

For the browser test, install Playwright separately as in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). With Playwright
and its Chromium browser available, run `node scripts/real-browser.mjs`.
It creates an isolated loopback fixture, an unpacked build and a disposable
browser profile. The script also accepts `--sdk`, `--malt` and
`--browser` paths. Keep generated builds and browser profiles out of Git.
