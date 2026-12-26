# Releasing Rowel (desktop)

Rowel ships for macOS (signed + notarized universal build), Windows (NSIS
installer) and Linux (.deb, .rpm, AppImage) through GitHub Releases, with a
silent in-app auto-updater. Every app carries the `rowel` command line tool
coding agents connect through; the release also offers that tool on its own,
and the browser extension's packages. This doc covers the one-time setup and
the per-release procedure. iOS is a separate workflow: see
[releasing-ios.md](releasing-ios.md).

## Overview

```
bump versions → run Release manually from Actions → CI builds all three platforms
             → DRAFT GitHub release (below)
             → you review, write the notes and publish → installed apps update on next launch
             → submit the extension packages to the stores by hand
```

What the draft holds:

| Asset | From |
| --- | --- |
| `Rowel_<version>_universal.dmg`, `Rowel_<version>_x64-setup.exe`, `Rowel_<version>_amd64.deb`, `Rowel-<version>-1.x86_64.rpm`, `Rowel_<version>_amd64.AppImage`, and their version-free copies | the app, each with the command line tool inside as a sidecar (`rowel-cli`), which Settings › General › Command line tool installs as `rowel` ([cli.md](cli.md#installing)) |
| `*.app.tar.gz`, `*.sig`, `latest.json` | the updater |
| `*.deb.asc`, `*.rpm.asc`, `*.AppImage.asc` | the OpenPGP signature of each Linux package, under its versioned and its version-free name |
| `rowel-<version>-universal-apple-darwin.zip` | the command line tool on its own: the sidecar out of the signed app, notarized |
| `rowel-<version>-x86_64-pc-windows-msvc.zip` | the same, the exe the installer carries |
| `Rowel_x64-portable.zip` | the Windows app as a portable copy: the exe the installer carries beside a `data` folder, which is what makes it keep everything there (`rowel_core::layout::portable_root`). No sidecar, and under a version-free name only |
| `rowel-<version>-x86_64-unknown-linux-gnu.tar.gz`, `rowel-<version>-aarch64-unknown-linux-gnu.tar.gz` | the same, built on Ubuntu 22.04 for a glibc 2.35 floor |
| `rowel_<extension version>_chromium.zip`, `rowel_<extension version>_firefox.zip` | the browser extension, for the Chrome Web Store, Edge Add-ons and addons.mozilla.org (Safari's is inside the macOS app) |
| `SHA256SUMS` | the checksums of the command line archives and the extension zips |
| `rowel-rust.cdx.json`, `rowel-js.cdx.json` | the SBOMs |

- **Workflow:** `.github/workflows/release.yml`: one matrix job per platform
  (`release`), then `cli` for the two Linux archives, `checksums` for
  `SHA256SUMS` and the signed Windows installer's entry in `latest.json`, and
  `attach-sbom` for the SBOMs, which wait for it because it creates the draft.
  `sbom` generates the SBOMs alongside.
- **macOS:** `universal-apple-darwin` (one binary for Apple Silicon + Intel),
  signed with the Developer ID Application cert (team `UFBL3F444A`), notarized
  and stapled by `tauri-apps/tauri-action`. The command line archive is
  notarized separately with `notarytool`; a bare binary cannot be stapled, so
  Gatekeeper checks it online.
- **Windows:** NSIS `-setup.exe` only, Authenticode-signed by
  [SignPath](https://app.signpath.io), which holds the certificate (one-time
  setup, step 4). `rowel.exe`, the command line tool and the installer are
  each signed, so the portable copy and the command line archive carry signed
  executables too; the uninstaller NSIS generates is not. With no signing
  policy named, the build ships unsigned. The MSI bundler is skipped while
  versions carry a pre-release suffix such as `1.0.0-alpha.1`; WiX only
  accepts numeric pre-release identifiers.
- **Linux:** `.deb`, `.rpm` and `.AppImage`, signed with the project's OpenPGP
  release key (one-time setup, step 5). Each has a detached signature beside
  it (`<package>.asc`). The `.rpm` carries one inside as well, which the
  bundler writes and `rpm`, `dnf` and `zypper` check; nothing reads one inside
  a `.deb` or an AppImage, so those have the detached signature only. The job
  stops before the build when the key is missing or is not the committed one.
- **Version-free copies:** every bundler filename carries the version
  (`Rowel_1.0.2_universal.dmg`), so each job also uploads a copy of its own
  installers under a fixed name — `Rowel_universal.dmg`, `Rowel_x64-setup.exe`,
  `Rowel_amd64.deb`, `Rowel_x86_64.rpm`, `Rowel_amd64.AppImage` — which makes
  `releases/latest/download/<name>` a permanent download link. Same bytes, same
  signatures, attested under both names. README.md and rowel.app link to these,
  so **the names are public API**: renaming one breaks those links. The
  `latestAssets` entry in the workflow's matrix is the mapping, and a job fails
  if its glob stops matching. The command line archives' names are public API
  too: `docs/serve.md` builds its download URL from them.
- **Update artifacts:** `createUpdaterArtifacts: true` in `tauri.conf.json`
  emits the platform-specific updater bundle plus a `.sig` made with the Rowel
  minisign key. `tauri-action` merges them into one `latest.json`, which the app
  fetches from `releases/latest/download/latest.json`.
- **Provenance + SBOM:** every installer, command line archive and extension
  zip gets a SLSA build-provenance attestation. The CycloneDX SBOMs are
  generated by the `sbom` job, which has a read-only token and no secrets, and
  attached to the release by `attach-sbom`.

## One-time setup

### 1. Updater signing keypair

A minisign keypair signs every update artifact; the app verifies it with the
public key embedded in `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`).
The public key is committed. The private key lives outside the repo, for
example at `~/.tauri/rowel.key`. To regenerate:

```sh
bun run tauri signer generate -w ~/.tauri/rowel.key
```

Then put the new `~/.tauri/rowel.key.pub` contents into
`plugins.updater.pubkey`. **If you lose the private key, existing installs can
no longer auto-update** and need a fresh manual install.

### 2. GitHub repository secrets

Set these under **Settings → Secrets and variables → Actions**. The Apple and
Google names predate the Tauri port and are kept as-is; `release.yml` maps them
onto the env names the Tauri bundler expects.

| Secret | How to produce it |
| --- | --- |
| `CERTIFICATES_P12` | Export the **"Developer ID Application: Oleksandr Chaplinsky (UFBL3F444A)"** certificate *with its private key* from Keychain Access as a `.p12`, then `base64 -i cert.p12 \| pbcopy`. It must be this certificate: the bundler compares the `.p12` against the hard-coded `APPLE_SIGNING_IDENTITY` and aborts on a mismatch. An "Apple Development" or "Apple Distribution" cert cannot be notarized for direct download. |
| `CERTIFICATES_P12_PASSWORD` | The password you set when exporting the `.p12`. |
| `APPLE_ID` | Apple ID email of the developer account. |
| `APPLE_ID_PASSWORD` | An **app-specific password** (appleid.apple.com → Sign-In and Security → App-Specific Passwords). Not your account password. |
| `APPLE_TEAM_ID` | `UFBL3F444A`. |
| `TAURI_SIGNING_PRIVATE_KEY` | Contents of `~/.tauri/rowel.key`. |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Password for that key (empty if generated without one). |
| `LINUX_SIGNING_KEY` | The armored private half of the OpenPGP release key (step 5). |
| `LINUX_SIGNING_KEY_PASSPHRASE` | Its passphrase. |
| `GOOGLE_OAUTH_CLIENT_ID` | Desktop-app OAuth client id from Google Cloud Console, baked in at compile time for Google Drive sync (`src-tauri/src/sync/auth.rs`). Unset → Drive sync reports "not configured". |
| `GOOGLE_OAUTH_CLIENT_SECRET` | The matching client secret. |
| `DROPBOX_APP_KEY` | App key of the Dropbox **App folder** app (App Console → your app → Settings), baked in at compile time for Dropbox sync (`src-tauri/src/sync/providers/dropbox/oauth.rs`). Public client with PKCE: there is no secret to set. Register `http://127.0.0.1:53682/auth/callback`, `…:53683/…` and `…:53684/…` as redirect URIs. Unset → Dropbox sync reports "not configured". |
| `GOOGLE_API_KEY` | An API key from Google Cloud Console → APIs & Services → Credentials, restricted to the Google Drive API, baked in at compile time for receiving shared secrets without a Google login (`src-tauri/src/sync/providers/gdrive/share.rs`). A public identifier, not a secret; the iOS workflow reads the same one. Unset → the app can send shares but not receive them. |

`APPLE_SIGNING_IDENTITY` is not a secret (it is the certificate's display
name) and is written directly in `release.yml`. If the certificate is ever
reissued under a different name, update it there and in `.env.example`.

### 3. The `release` environment

The two jobs that receive signing secrets, `release` in `release.yml` and
`release-ios` in `release-ios.yml`, run in the GitHub environment `release`.
GitHub creates it, with no rules, the first time one of them runs, and while it
has none the repository secrets above reach those jobs as before. Setting it up
keeps the signing secrets away from every other job and ref, and puts each
release behind your approval. In **Settings → Environments** (**New
environment** → `release`, if no run has created it yet):

1. **Deployment branches and tags** → *Selected branches and tags* → add the
   branch `main`. *Run workflow* offers every branch and tag that has the
   workflow file; this rule is what refuses the others. *Release iOS* is also
   run against a `v<version>` tag to rebuild or replace an IPA
   ([releasing-ios.md](releasing-ios.md), step 3): to keep that, add the tag
   pattern `v*` too, and protect `v*` tags with a tag ruleset so only you can
   create them.
2. **Required reviewers** → add yourself. A run then waits on its Actions page
   for your approval before the signing jobs start. Leave *Prevent
   self-review* off while you are the only reviewer, or you cannot approve your
   own runs.
3. **Environment secrets** → add the signing secrets, then delete the
   repository secrets of the same names:
   - desktop: `CERTIFICATES_P12`, `CERTIFICATES_P12_PASSWORD`, `APPLE_ID`,
     `APPLE_ID_PASSWORD`, `APPLE_TEAM_ID`, `TAURI_SIGNING_PRIVATE_KEY`,
     `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `LINUX_SIGNING_KEY`,
     `LINUX_SIGNING_KEY_PASSPHRASE`;
   - iOS: `APPLE_API_KEY_P8`, `APPLE_API_KEY`, `APPLE_API_ISSUER`.

   GitHub cannot move a secret or show its value, so enter each one again from
   its source (the table above, and [releasing-ios.md](releasing-ios.md) for
   the iOS ones). An environment secret takes precedence over a repository
   secret of the same name, so the workflows use the new copies as soon as they
   are saved; deleting the repository copies is what takes the values out of
   every other job's reach. The compile-time values (`GOOGLE_OAUTH_CLIENT_ID`,
   `GOOGLE_OAUTH_CLIENT_SECRET`, `DROPBOX_APP_KEY`, `GOOGLE_API_KEY`,
   `GOOGLE_OAUTH_IOS_CLIENT_ID`) are read by the same two jobs only, and can
   move with them.

### 4. Windows code signing (SignPath)

The Windows certificate's private key stays in SignPath. The Windows leg
uploads what it built as a workflow artifact and asks SignPath to sign it;
SignPath checks with GitHub that the artifact came from a run of this
repository before it does. In the SignPath organization
`c935cee1-c8ad-408e-9d00-0e727f64a83b`, project `rowel`:

1. **Trusted build system:** *GitHub.com*, linked to the project, with the
   [SignPath GitHub App](https://github.com/apps/signpath) installed on
   `fwdai/rowel`.
2. **Artifact configurations**, under these slugs. A workflow artifact arrives
   as a zip, so both start at `<zip-file>`. `product-name` makes SignPath
   refuse a file that does not name the product, which SignPath Foundation
   requires of everything signed with its certificate. The app's and the
   installer's come from `productName` in `tauri.conf.json`, the command line
   tool's from `src-tauri/crates/cli/build.rs`, which reads the same file.

   `executables`:

   ```xml
   <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
     <zip-file>
       <pe-file path="rowel.exe" product-name="Rowel"><authenticode-sign/></pe-file>
       <pe-file path="rowel-cli.exe" product-name="Rowel"><authenticode-sign/></pe-file>
     </zip-file>
   </artifact-configuration>
   ```

   `installer`:

   ```xml
   <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
     <zip-file>
       <pe-file path="Rowel_*_x64-setup.exe" product-name="Rowel"><authenticode-sign/></pe-file>
     </zip-file>
   </artifact-configuration>
   ```

3. **Signing policies:** `test-signing` (the self-signed test certificate) and
   `release-signing` (the certificate users' machines trust). On
   `release-signing`, verify the origin and allow the branch `main` only.
4. **CI user:** create one, add it as a Submitter on both policies, and store
   its API token as the secret `SIGNPATH_API_TOKEN` on the `release`
   environment.
5. **Which policy a release signs under** is the variable
   `SIGNPATH_SIGNING_POLICY_SLUG` on the `release` environment. Leave it unset
   and the Windows build ships unsigned; `test-signing` runs the whole
   pipeline with a certificate no machine trusts, which is for trying it, not
   for publishing; `release-signing` is the one to release with.

There are two signing requests per release: the executables, then the
installer rebuilt around them, because SignPath cannot sign files inside an
NSIS installer. A policy with an approval process holds each request until it
is approved on app.signpath.io, and the workflow waits up to an hour for each.

The signed installer replaces the unsigned one `tauri-action` had already put
on the draft, with a new updater signature, since Authenticode changes the
file. The `checksums` job then points `latest.json` at it.

### 5. Linux package signing key

Linux has no signing authority to apply to: packages are signed with an
OpenPGP key of the project's own, and a user who wants to check one imports
its public half. That half is committed as `docs/rowel-release-key.asc`, which
README.md tells users to import; the private half is a secret of the `release`
environment.

```sh
gpg --quick-generate-key "Rowel Releases <security@rowel.app>" rsa4096 sign never
FPR=$(gpg --list-keys --with-colons "Rowel Releases" | awk -F: '$1 == "fpr" { print $10; exit }')
gpg --armor --export "$FPR" > docs/rowel-release-key.asc       # commit this
gpg --armor --export-secret-keys "$FPR" | pbcopy               # the secret LINUX_SIGNING_KEY
```

- Give the key a passphrase when `gpg` asks, and save it as
  `LINUX_SIGNING_KEY_PASSPHRASE`. The workflow refuses a key without one.
- `rsa4096 sign` is one RSA key that signs, with no subkeys, so there is no
  question of which key signed a package, and RSA is what every `rpm` still
  in use can verify.
- Keep the private key and the revocation certificate `gpg` wrote
  (`~/.gnupg/openpgp-revocs.d/<fingerprint>.rev`) somewhere safe and offline.
  **A lost key cannot sign the next release**, and a replacement is a key no
  user has imported: every `rpm --import` and `gpg --import` has to be done
  again, from a README that says why.

`scripts/sign-linux-packages.sh` does the signing and checks every signature
against the committed public key alone. The Linux leg runs it once before the
build, with no package, to prove the secret is that key's other half and that
its passphrase opens it.

### 6. Update endpoint

The repo is public, so the updater reads straight from GitHub Releases:

```json
"endpoints": ["https://github.com/fwdai/rowel/releases/latest/download/latest.json"]
```

`/releases/latest` only ever points at a **published, non-draft, non-prerelease**
release, so the updater sees a version only once you publish it. Integrity is
enforced by the minisign signature the app verifies against the embedded
pubkey.

## The macOS command line tool

Tauri signs `externalBin` executables with the app’s entitlements. Those are
granted by the app’s embedded profile, which the CLI does not have. A valid,
notarized signature can still yield a SIGKILL before the CLI reaches `main`.

Keep the macOS release on `tauri.release.macos.conf.json`. Both release paths
build one universal CLI with `scripts/build-macos-cli.sh`. The pre-bundle hook
signs the Safari extension with its own entitlements and the CLI with **none**
(Developer ID, hardened runtime and timestamp for both). Tauri copies these
through `bundle.macOS.files` before signing and notarizing the app with its
usual profile. Never change nested code after the outer signature is sealed.

`scripts/check-macos-cli.sh` is the gate. It inspects both architectures for
the release signature and for entitlements, and runs the tool with `--help` on
the host. It runs three times:

- on the signed input, in the pre-bundle hook, so a CLI macOS would refuse
  stops the build before anything is bundled, notarized or uploaded;
- on the bundled CLI, which must be that input byte for byte;
- in CI, on the `rowel` unpacked from the ZIP, likewise.

A release must pass it as well as notarization of both the app and the CLI
archive. `scripts/test-macos-cli-gate.sh` proves the entitlement half of the
gate on fixtures, a clean one it must accept and two it must refuse. Both
release paths run it before the build, with the `lipo` and `codesign` of the
machine doing the release, and CI's macOS job runs it too.

## The macOS provisioning profile

`src-tauri/Entitlements.plist` requests `keychain-access-groups`, which the
data-protection keychain needs before it will accept a biometry-protected item
(`secure_store::GateMode::Protected`). That entitlement is **provisioning-profile
gated**: macOS checks it against a profile embedded in the bundle, and if no
profile grants it the kernel refuses to spawn the app. The process dies on
SIGKILL before `main` — no crash report — while codesign, notarization and
`spctl` all still report success. This is exactly how 1.0.0-alpha.1 and
1.0.0-alpha.2 shipped unlaunchable, and why both were withdrawn.

So the entitlement and the profile are a matched pair. `src-tauri/embedded.provisionprofile`
is committed to the repo (a Developer ID profile is not a secret — it carries
public certificates, the team id, and an ~18-year expiry), and
`bundle.macOS.files` in `tauri.conf.json` copies it to `Contents/embedded.provisionprofile`
before signing.

### Creating or renewing it

The profile can only be made in the Apple Developer portal — it cannot be
generated from CI or from the signing certificate alone.

The current profile — App ID `app.rowel.desktop` (`HP35R6KD98`), profile
"Rowel Desktop Developer ID" (`4G56YBHLB4`) — expires **2044-09-11**, so this is
a once-a-decade chore. It grants `keychain-access-groups = ['UFBL3F444A.*']`,
which covers any group under the team prefix.

1. **Register the App ID.** [Identifiers](https://developer.apple.com/account/resources/identifiers/list)
   → **+** → *App IDs* → *App*. Bundle ID **explicit**, `app.rowel.desktop`,
   matching `identifier` in `tauri.conf.json` exactly.
2. **Create the profile.** [Profiles](https://developer.apple.com/account/resources/profiles/list)
   → **+** → under *Distribution* pick **Developer ID** — not Development, not
   Mac App Store. Select the App ID and the *Developer ID Application*
   certificate, and download the `.provisionprofile`.

   You do not need to tick a "Keychain Sharing" capability on the App ID.
   Developer ID profiles grant `TEAMID.*` for keychain access groups by
   default, and the capability is not one the App Store Connect API can set.
3. **Commit it** as `src-tauri/embedded.provisionprofile`.
4. **Verify** before building anything:

   ```sh
   bun scripts/check-macos-entitlements.mjs
   ```

   It fails if the profile is missing, expired, not a Developer ID profile, or
   does not grant every group the entitlements ask for. The release workflow
   runs it before the build, and smoke-tests that the signed app actually
   launches afterwards.

Renewing is step 2 onwards — the App ID persists. If the team id ever changes,
update the group in `Entitlements.plist` too.

### iCloud sync: the App ID capability and the CloudKit schema

`Entitlements.plist` also asks for `com.apple.developer.icloud-services`
(`CloudKit`), `com.apple.developer.icloud-container-identifiers`
(`iCloud.app.rowel`) and `com.apple.developer.icloud-container-environment`
(`Production`), which iCloud sync runs on
(`src-tauri/src/sync/providers/icloud`). All three are profile-gated exactly like
`keychain-access-groups`, so the profile has to grant them — and a profile only
does once the App ID has the capability. The check script fails the build until
then, with "profile does not grant …", which is the intended outcome: a build
that asked for them without a grant would be SIGKILLed at launch.

The environment key is the one nothing else would miss. The profile granting
`Production` is not the app asking for it: CloudKit reads the signature, and a
signature without the key is given the **Development** environment. Xcode's
export writes the key into the iOS app; Tauri hands `Entitlements.plist` to
`codesign` as it is. Releases up to 1.2.3 shipped without it, so a Mac synced
with other Macs and never with an App Store iPhone (#843), with no error on
either side. The check script refuses a file that asks
for CloudKit without `Production`, and `check-ipa-entitlements.sh` refuses an
IPA signed for anything else. To see which environment a running build is on:

```sh
/usr/bin/log stream --debug --predicate 'process == "cloudd"' | grep --line-buffered rowel
```

then sync; `iCloud.app.rowel:Sandbox` is Development.

One-time, in the Developer portal, before regenerating the profile:

1. **Create the container.** [Identifiers](https://developer.apple.com/account/resources/identifiers/list)
   → **+** → *iCloud Containers* → `iCloud.app.rowel`. One container for both
   platforms: the iOS app (`app.rowel.mobile`) syncs to the same one.
2. **Enable iCloud on both App IDs.** `app.rowel.desktop` and `app.rowel.mobile`
   → *iCloud* → tick *CloudKit* → *Configure* → select `iCloud.app.rowel`.
3. **Regenerate the Developer ID profile** (step 2 of the list above: the
   capability change invalidates the existing profile), commit it, and run
   `bun scripts/check-macos-entitlements.mjs`. It should now report the two
   iCloud keys among the granted ones.
4. **Deploy the schema.** In the [CloudKit Console](https://icloud.developer.apple.com/)
   for `iCloud.app.rowel`, Development environment, record type `VaultEntry`
   with fields `pack` (Asset) and `size` (Int64), and an index on
   `recordName` marked *Queryable* (the listing is a `TRUEPREDICATE` query on
   the type and CloudKit refuses it without that index). Then *Deploy Schema
   Changes…* to Production. Released builds talk to Production; nothing
   synced from Xcode is visible to them, and a type that was never deployed
   makes every run fail with "did not find record type". Do not reset the
   Development environment: Macs on 1.2.3 and earlier keep their packs there
   until they update.

Until all four are done, a signed macOS build does not launch at all if the
entitlements are in and the profile is not, and a build without the
entitlements simply does not offer iCloud: the app reads its own signature at
startup (`icloud::supported`) and lists only the providers it can connect in
`app_status`. `tauri dev` is unsigned and never offers it.

The profile does **not** grant `com.apple.security.application-groups`, and
does not need to: the app and its Safari extension share
`UFBL3F444A.app.rowel.desktop`, a macOS-style group (team id, dot, name) that
macOS grants on the signature's team id alone. The check script accepts
exactly that form without a profile grant, and refuses a `group.` id, which
macOS 15+ gates behind a profile. The Safari extension's own entitlements
(`src-tauri/gen/safari`) are checked too, against no profile at all. See
[safari-extension.md](safari-extension.md).

This can also be driven through the App Store Connect API
(`POST /v1/bundleIds`, then `POST /v1/profiles` with
`profileType: MAC_APP_DIRECT` and the Developer ID certificate ids), which is
how the current profile was made.

## Per-release procedure

1. **Bump the versions.**
   - The app, in all three files (keep them identical):
     - `src-tauri/tauri.conf.json` → `version` (this is what the release tag
       and name are derived from, via `v__VERSION__`, and what the command
       line archives are named after)
     - `package.json` → `version`
     - `src-tauri/Cargo.toml` → `version` (then `cargo update -p rowel
       --manifest-path src-tauri/Cargo.toml` so `Cargo.lock` follows)

     The workspace crates (`crates/*`, the command line tool among them) keep
     `0.1.0`: they are never released on their own, and the tool ships under
     the app's version.
   - The browser extension, when it changed since the last release: `version`
     and `version_name` in `extension/rowel/manifest.json`, its one home
     ([browser-extension.md](browser-extension.md#versioning)). A store
     refuses an upload whose version it has already seen.
2. Merge that to `main`. CI's supply-chain job must be green: it fails when a
   `@tauri-apps/*` npm package and its Rust crate are on different major.minor
   releases, which is exactly the check `tauri build` would otherwise fail on
   release day (`scripts/check-tauri-versions.mjs`).
3. Trigger the build by hand: GitHub → Actions → *Release* → *Run workflow*,
   with `main` selected. The picker offers any branch or tag that has the
   workflow file; once the `release` environment is set up (one-time setup,
   step 3), its branch rule refuses the others, and the run waits for your
   approval before it builds. Nothing releases automatically — not
   on merge, not on a pushed tag — so a release only ever happens when you ask
   for one. Shipping iOS in the same version is a separate manual run
   ([releasing-ios.md](releasing-ios.md)) that must come **after** this one:
   this workflow creates the draft release, and the iOS run only attaches its
   IPA to a draft that already exists.
4. Wait for every job: the three platform jobs and `sbom`, then the two Linux
   `cli` jobs and `attach-sbom`, then `checksums`. The Windows job stops
   twice for a SignPath signing request; when the policy has an approval
   process, approve each on app.signpath.io within the hour (one-time setup,
   step 4). The Linux job stops in its first minute if the OpenPGP release
   key is not set up (one-time setup, step 5). Do not publish before
   `checksums` is green: until it has run,
   `latest.json` still describes the unsigned installer the signed one
   replaced, and Windows installs cannot update.
   Together the jobs fill one **draft** release
   `Rowel v<version>` with the assets in the table above. The Linux job
   replaces the placeholder body with GitHub's auto-generated release notes.
5. **Smoke-test the draft's assets** on at least one machine per platform:
   install the app, then Settings › General › Command line tool › Install,
   and `rowel status` in a new terminal; unpack a command line archive and run
   `rowel --help`; check one archive against `SHA256SUMS`, and one Linux
   package against its `.asc` as README.md describes.
6. **Write the release notes.** The generated list is per pull request; put a
   short summary for users above it. While the agent features are new, say:
   - what they are and that they are off by default (Settings › Browser &
     agents › Agents, and a lockbox's *Agents can use items in this lockbox*),
     linking [agents.md](agents.md);
   - that coding agents connect through the bundled `rowel` command, installed
     from Settings › General › Command line tool, and that MCP configs should
     name it by the full path the row shows;
   - that the browser extension's agent mode needs the extension version in
     this release (and the store versions once they are approved);
   - that the command line tool is also attached on its own, for a box
     without the app ([serve.md](serve.md#installing-the-command-line-tool)),
     with `SHA256SUMS`;
   - what `env` mode does not protect: the approved command receives the
     value ([agents.md](agents.md#what-is-and-is-not-protected)).
7. Review the draft and **Publish** it. Once published, installed apps pick it
   up on next launch, and the `releases/latest/download/` links on README.md
   and rowel.app serve this version's installers.
8. **Submit the extension**, when its version changed. The release's zips are
   the uploads; nothing in CI talks to the stores.
   - **Chrome Web Store:** the developer dashboard → the Rowel item →
     *Package* → *Upload new package* → `rowel_<version>_chromium.zip`, then
     *Submit for review*. The zip has no `key`, which the store refuses; the
     listing has its own ID, which the host already allows. Edge Add-ons
     takes the same zip in Partner Center, but its listing's ID has to be in
     the host's `chromium_origins` before that extension can connect
     ([browser-extension.md](browser-extension.md)).
   - **Firefox (addons.mozilla.org):** the Developer Hub → *Upload New
     Version* → `rowel_<version>_firefox.zip`. The build copies the files,
     stamps the manifest and zips; nothing is compiled or minified by it. If
     a reviewer asks for source, give them `extension/` at the release's tag
     and the build steps in browser-extension.md.
   - **Safari:** nothing to submit. The extension is inside the macOS app and
     updates with it.

## Local signed build (macOS)

To produce a signed + notarized universal build on your Mac without CI:

```sh
cp .env.example .env   # then fill in the values
./scripts/release-local.sh
```

Artifacts land in `src-tauri/target/universal-apple-darwin/release/bundle/`.
The Developer ID certificate must be in your login keychain; the script signs
with `APPLE_SIGNING_IDENTITY` from `.env` and does not need the `.p12`.

Every macOS bundle carries the Safari extension in `Contents/PlugIns`, built
and signed before bundling by `scripts/build-safari-extension.sh`
(`beforeBundleCommand` in `tauri.macos.conf.json`). That needs Xcode, and
`xcodegen` (`brew install xcodegen`) whenever `src-tauri/gen/safari/project.yml`
changed; see [safari-extension.md](safari-extension.md).

For an unsigned smoke build of just the app bundle (no DMG, no notarization),
any minisign key satisfies the updater-artifact step:

```sh
bun run tauri signer generate -w /tmp/test.key --ci
TAURI_SIGNING_PRIVATE_KEY="$(cat /tmp/test.key)" bun run tauri build --bundles app
```

## How the in-app updater behaves

`src/api/autoUpdate.ts` runs once at launch. It is a no-op in dev builds,
calls `check()`, and on an available update downloads, installs and relaunches.
Failures (offline, endpoint down) are logged and swallowed so they never block
startup. Required capabilities live in `src-tauri/capabilities/desktop.json`
(`updater:default`, `process:default`).

## Known limitations

- The `.deb` and the AppImage carry no signature inside, only the detached
  `.asc` beside them: `apt` and `dpkg` verify a signed repository, not a
  package, and nothing checks an AppImage's embedded signature when it runs.
  The standalone Linux command line archives are not OpenPGP-signed either:
  the `cli` job is outside the `release` environment and never sees the key.
  They have their attestation and `SHA256SUMS`.
- A Windows build made with no signing policy, or under `test-signing`, shows
  an unknown publisher, and SmartScreen warns on first launch. A newly issued
  certificate can still draw that warning until it has built reputation.
- The Windows uninstaller is not signed: NSIS generates it while it builds the
  installer, where SignPath cannot reach.
- **Always launch the signed build before publishing the draft release.**
  Notarization does not check entitlements against a provisioning profile, so a
  bundle can pass signing, notarization and Gatekeeper and still be incapable of
  starting. The release workflow now smoke-tests this, but do it yourself too.
