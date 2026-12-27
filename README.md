# signleak

Find leaked **app-signing material** in a repository and its **git history**: Apple `.p8` keys, `.p12`
certificates, Android keystores, Play service-account keys, signing passwords, provisioning profiles.
For each finding, signleak tells you exactly how to rotate it.

```sh
npx signleak scan
```

## Why another scanner?

General secret scanners match text patterns, so they are a poor fit for signing material:

- **Most of it is binary.** A `.jks`, `.p12` or `.mobileprovision` has no token prefix to match.
  signleak reads the formats instead: the JKS magic number, the PKCS#12 ASN.1 structure, and the plist
  inside the CMS envelope of a profile.
- **"Rotate the secret" doesn't tell you what to do.** Rotating an Android upload key means asking Play
  Console for an upload key reset. Revoking an Apple distribution certificate leaves App Store apps
  running but stops in-house Enterprise apps from launching. An APNs `.p8` key never expires. Every
  rule comes with the exact steps and links to Apple's and Google's docs.
- **Templates create false alarms.** Every React Native project commits `debug.keystore` with the
  password `android`, and every Firebase app has a `google-services.json`. signleak reports these as
  info, not as leaks.

Use signleak alongside [gitleaks](https://github.com/gitleaks/gitleaks) or
[TruffleHog](https://github.com/trufflesecurity/trufflehog), not instead of them. Those cover API tokens;
signleak covers the signing files and passwords they don't understand.

## Example

```text
$ npx signleak scan
CRITICAL  android/app/upload.keystore  (deleted, still in git history since 071549f)
  Android signing keystore  [android-keystore]
  The key that signs your Android app. With the upload key (plus its password) someone can upload builds as you; with the app signing key itself they can ship updates that install over your app.
  No longer in the current files, but still in git history, so in every clone and fork. Rotate first.
  1. If the app uses Play App Signing (required for new apps since August 2021): request an upload key reset in Play Console and sign future uploads with a new keystore.
  2. If this is the app signing key itself, upgrade it through Play App Signing (key rotation).
  3. Keep the new keystore out of the repo: EAS remote credentials, or a base64 CI secret.
  4. Optional once rotated: purge it from history with git filter-repo.
  https://support.google.com/googleplay/android-developer/answer/9842756
  https://developer.android.com/studio/publish/app-signing

CRITICAL  ios/AuthKey_7KQ2M9XW4P.p8:1  (committed)
  Apple .p8 private key — key ID 7KQ2M9XW4P  [apple-auth-key]
  ...

HIGH      android/gradle.properties:2  (committed)
  Plain-text signing password  [signing-password]
  ...
  3. Delete the password from the committed file.

3 findings (2 critical, 1 high) in 2 files and 1 history object.
```

## What it detects

| Rule                         | Severity | What                                                                                         |
| ---------------------------- | -------- | -------------------------------------------------------------------------------------------- |
| `apple-auth-key`             | critical | `AuthKey_<KEY ID>.p8`: an App Store Connect API key or an APNs / Sign in with Apple key      |
| `private-key`                | critical | A PEM private key with real key material, in any text file (also inside JSON or `.env`)      |
| `pkcs12-bundle`              | critical | `.p12` / `.pfx` certificate with its private key, detected by structure                      |
| `android-keystore`           | critical | JKS, JCEKS or PKCS#12 keystore, whatever the file is called                                  |
| `google-service-account-key` | critical | Service-account JSON with a private key (Play publishing, Firebase Admin)                    |
| `eas-local-credentials`      | high     | Expo `credentials.json` holding keystore or certificate passwords                            |
| `signing-password`           | high     | `storePassword` / `keyPassword` literals in Gradle files or `*.properties`                   |
| `provisioning-profile`       | low      | Committed `.mobileprovision`; **medium** once it, or its certificate, expires within 30 days |
| `android-debug-keystore`     | info     | The template `debug.keystore`: fine to commit                                                |
| `firebase-config`            | info     | `google-services.json` / `GoogleService-Info.plist`: not secret, but restrict the API key    |

### Where the file is changes the advice

- **Committed:** rotate the credential, then remove it from the repo. A file you deleted or edited
  locally still counts as committed until that change is committed too, so the committed copy is checked.
- **Uncommitted edit to a tracked file:** reported as medium. Nothing to rotate yet; take the value out
  before you commit.
- **Untracked and not ignored:** reported as medium, because it is one `git add .` away from a leak.
  Nothing to rotate yet; add it to `.gitignore`.
- **Deleted but still in history:** reported with the commit that added it. Past versions of the same
  file are grouped into a single finding. Deleting a file doesn't remove it from clones, so the advice
  is to rotate first.
- **Ignored by `.gitignore`:** not reported. That is where local signing files belong.

## Usage

```text
signleak scan [path] [options]

  -f, --format <text|json|sarif>   Output format (default: text)
  -o, --output <file>              Write the report to a file instead of stdout
      --fail-on <severity|none>    Exit 1 when a finding is at least this severe (default: high)
      --no-history                 Skip files that only exist in git history
```

Exit codes: `0` nothing at the `--fail-on` level, `1` findings at that level, `2` usage or runtime error.

Run it on a subfolder (`signleak scan android`) to limit both the working tree and the history check
to that folder. A folder that isn't a git repo is walked directly, skipping `node_modules`, `Pods` and
build output.

### Pre-commit hook

Staged files count as committed, so a pre-commit hook stops a key before it lands:

```sh
npx --yes signleak@0 scan --no-history
```

### Ignoring files

Add glob patterns, one per line, to a `.signleakignore` file at the repository root:

```gitignore
# test fixtures with throwaway keys
test/fixtures/**
```

## GitHub Actions

Upload the SARIF report, and findings show up in the repository's Security tab and as annotations on
pull requests:

```yaml
name: signleak
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  signleak:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # full history, so deleted files are checked too
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npx --yes signleak@0 scan --format sarif --output signleak.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: signleak.sarif
```

Without `fetch-depth: 0`, checkout makes a shallow clone: the history check then sees only the latest
commit, and signleak prints a warning on stderr. Code scanning is free on public repositories; private repositories need GitHub Code Security.

## Safety

signleak is meant to run on repositories full of secrets, so it is built to be safe to run:

- **Zero runtime dependencies.** Nothing gets installed except signleak itself.
- **Never prints secret values.** Output contains paths, line numbers, key IDs and service-account
  emails, never passwords or key material.
- **No network access.** Keys aren't checked against Apple or Google.
- **Read-only.** It runs only `git rev-parse`, `ls-files`, `rev-list`, `cat-file` and `log`, and
  writes nothing except the `--output` file.
- **Stays inside the repository.** Symlinks are never followed. Files over 5 MB are skipped.

## Limitations

- The history check reads files whose names look like signing files or their config (`.p8`, `.p12`,
  `.jks`, `.keystore`, `.pem`, `.key`, `.json`, Gradle, `.properties`, `.env`), up to 1 MB each. In
  the working tree every file is checked by content.
- Encrypted files (fastlane match, git-crypt) are not decrypted, so they aren't reported.
- Tested on macOS and Linux.

## Roadmap

- `signleak expiry`: one table of expiry dates for local provisioning profiles, keychain
  certificates, keystores and your domains' TLS certificates.
- A GitHub Action wrapper and a baseline file for accepted findings.
- Rotation playbooks as Claude Code skills.

## Contributing

You need Node 22.18 or later, which runs the TypeScript sources directly. Then:

```sh
npm install
npm test          # node --test, no build step
npm run typecheck
npm run format
```

Test fixtures (keys, keystores, certificates, profiles) are generated while the tests run, with
`node:crypto` and `openssl`. Never commit real-looking keys: they trip GitHub push protection and every
secret scanner pointed at this repo.

## License

[MIT](LICENSE)
