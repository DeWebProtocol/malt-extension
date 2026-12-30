# MALT Extension

## Scope and trust boundaries

- Check the branch, status and remote before editing. Follow the local
  workspace guide when present. This Manifest V3 extension owns device
  signing for Console UnixFS and a separate encrypted file manager.
  Keep Gateway authorization, the Studio frontend and SDK implementation
  in their respective repositories.
- `worker.mjs` installs the bridge. `bridge.mjs` validates the external port,
  top-level document, selected origin, route and browser permission.
  Preserve those checks even when the manifest permits an HTTPS connection.
  Keep the manifest key stable for unpacked builds. Check the actual store ID
  against the Console and Gateway origin configuration before distribution.
- `permissions.mjs` scopes grants to the selected Gateway, tenant, principal,
  app and Bucket. Recheck identity, access and grant validity. Read access
  cannot sign. Test revocation, port closure, login changes and Gateway
  switches when editing session handling.
- Keep external UnixFS requests separate from the encrypted tab in `ui/`.
  `openEncrypted` may open a tab after authorization. Never return file
  contents, recovery secrets, private keys or API credentials over the bridge.
  Keep API-key requests separate from Console cookies. Preserve local
  verification in `lib/` and test only with disposable accounts and fixtures.
- `build.mjs` packages the allowlisted files and verifies writer assets.
  Update the exact `@dewebprotocol/malt` archive in `package.json` and
  `package-lock.json` together. Keep KMS and writer inputs on the same SDK
  revision and preserve asset checksums, provenance and license notices.

## Validation

Use Node 24, npm and Chromium 137 or later. For implementation or dependency
changes run the following from the repository root in order.

```sh
npm ci --ignore-scripts
npm run build
npm test
```

- Load `dist/` as the unpacked extension. Follow `.github/workflows/ci.yml`
  to install Playwright and its Chromium browser separately, set `NODE_PATH`
  and run `node scripts/real-browser.mjs`. Include this check for changes to
  origins, permissions, signing, encrypted files or packaging.
- Use `--malt` and the loopback `--origin` option of `build.mjs` only for
  development. Repeat the normal locked build before reporting distribution
  readiness. Keep generated builds, browser profiles and credentials out of Git.
- For guide-only edits verify command names, paths and manifest assumptions.
  Run `git diff --check` and inspect the staged files before committing.

## Delivery

Use a focused branch and PR to `main`. Keep unrelated SDK upgrades separate.
Publishing an extension or changing a live Gateway configuration requires
a separate explicit request.
