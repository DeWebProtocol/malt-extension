# Extension browser test

Run from the extension repository with Node.js 22.12 or later. Use the
Playwright version in CI and install the full Chromium browser. The test
uses Playwright's pipe connection to load a development build in an isolated,
headless profile. It never opens an existing browser profile.

```sh
npm ci
npm install --prefix /tmp/malt-browser-tools playwright@1.58.2
/tmp/malt-browser-tools/node_modules/.bin/playwright install chromium
NODE_PATH=/tmp/malt-browser-tools/node_modules node scripts/real-browser.mjs
```

If Playwright is already installed, point `NODE_PATH` at its parent
`node_modules` directory. The following options are available.

| Option | Default | Purpose |
| --- | --- | --- |
| `--browser` | Playwright Chromium | Path to a Chrome or Chromium executable supporting CDP `Extensions.loadUnpacked` |
| `--sdk` | `vendor/malt-app-sdk` | SDK source directory for both the Console fixture and the extension build |
| `--malt` | `node_modules/@dewebprotocol/malt` | Package containing the writer and its checksum manifest |

By default the script builds a temporary copy, starts two loopback origins on random
ports, and runs one browser. Its temporary profile, downloads and build are
removed on exit. Allow local HTTP connections to `127.0.0.1`. No Gateway
credentials or deployed services are needed.

The checks cover top-level origin restrictions, grants on separate Buckets,
denial and revocation, Ed25519 verification, and the boundary between web
signing and extension-only encryption. The encrypted file page uses the real
WASM writer and Web Crypto to initialize, lock and reopen a Bucket, manage
files and reject ciphertext from a different Bucket. The in-memory Gateway
fixture supplies identity, metadata, blocks and publication responses.

## Local Go Gateway integration

The Go test harness can run the same script from this repository with
dedicated stdin and stdout pipes. The script starts one listener on a
random `127.0.0.1` port for Chromium and forwards API requests through
the pipes to the Go HTTP handler. This mode skips the mock servers.

| Input | Value |
| --- | --- |
| `MALT_EXTENSION_TEST_PIPE` | Set to `1` to enable the Go harness. |
| First stdin line | One UTF-8 API key for a temporary account with permission to create and write encrypted Buckets. Keep stdin open for replies. |
| `MALT_EXTENSION_TEST_CHROME` | Optional absolute browser executable path. An explicit `--browser` takes precedence. |

Each stdout line is one JSON request with numeric `id`, HTTP `method`,
`url` beginning with `/api/v1/`, string-valued `headers` and base64 `body`.
For each request the Go harness writes one JSON line to stdin, in order,
with the same `id`, numeric HTTP `status`, `headers` mapping names to arrays
of strings, and base64 `body`. Terminate and flush each line with LF.
The request headers contain the test credential. Keep the pipes private
and collect diagnostics from stderr only.

The test opens the extension file page, authenticates, creates a new encrypted
Bucket and directory, uploads a file, locks the Bucket, and checks both
incorrect and correct recovery keys. It compares the downloaded bytes with
the original, deletes the file, refreshes to verify the deletion, and
disconnects. The Bucket and its history remain in the disposable Gateway
until the Go harness tears down its storage.
