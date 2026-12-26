![Rowel — Local-first Secrets Manager](docs/banner.svg)

<div align="center">

**Keep every password, passkey, card, ID, SSH key, `.env` file, bank account, Wi-Fi network and more in one encrypted vault on your own devices. No account, no server, no subscription.**

[![CI](https://github.com/fwdai/rowel/workflows/CI/badge.svg)](https://github.com/fwdai/rowel/actions)
[![Release](https://img.shields.io/github/v/release/fwdai/rowel?include_prereleases&label=Release)](https://github.com/fwdai/rowel/releases)
[![Downloads](https://img.shields.io/github/downloads/fwdai/rowel/total?label=Downloads)](https://github.com/fwdai/rowel/releases)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

</div>

<img width="1012" alt="Rowel lock screen — vault sealed, master password prompt with Touch ID" src="docs/screenshots/lock-screen.png">

<div align="center">
Free and open source, because basic personal security should be. Runs on macOS, Windows, Linux and iOS. Sync is optional and goes through your own cloud, which only ever stores ciphertext.

[rowel.app](https://rowel.app) · [Threat model](docs/threat-model.md) · [Browser extension](docs/browser-extension.md) · [Agents](docs/agents.md) · [Security policy](SECURITY.md)

</div>

## Install

Download it directly — every link gives you the newest release:

| Platform          | Download                                                                                                                                                                                                                                                       |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| macOS (Universal) | [.dmg](https://github.com/fwdai/rowel/releases/latest/download/Rowel_universal.dmg)                                                                                                                                                                            |
| Windows (x64)     | [setup .exe](https://github.com/fwdai/rowel/releases/latest/download/Rowel_x64-setup.exe) · [portable .zip](https://github.com/fwdai/rowel/releases/latest/download/Rowel_x64-portable.zip)                                                                    |
| Linux (x86_64)    | [.deb](https://github.com/fwdai/rowel/releases/latest/download/Rowel_amd64.deb) · [.rpm](https://github.com/fwdai/rowel/releases/latest/download/Rowel_x86_64.rpm) · [.AppImage](https://github.com/fwdai/rowel/releases/latest/download/Rowel_amd64.AppImage) |
| iOS               | [App Store](https://apps.apple.com/app/rowel-mobile/id6811798288)                                                                                                                                                                                              |

These names have no version in them, so they always resolve to the newest
release — from the next release onwards. Until that one is out, take the
versioned installer from the [releases page](https://github.com/fwdai/rowel/releases/latest);
it stays there alongside the version-free copy either way. iOS has no file to
download: it comes from Apple, through the App Store.

On macOS you can also install with [Homebrew](https://brew.sh):

```bash
brew install --cask rowel
```

or install with the [GitHub CLI](https://cli.github.com), grab the latest installer for your OS:

```bash
gh release download --repo fwdai/rowel --pattern 'Rowel_universal.dmg'   # macOS; use Rowel_x64-setup.exe (Windows), Rowel_amd64.deb, Rowel_x86_64.rpm or Rowel_amd64.AppImage (Linux)
```

On desktop, Rowel updates itself after that, and it only installs updates whose signature checks out. If you would rather decide when, turn off **Install updates automatically** in Settings › General and Rowel will only tell you a new version is out.

### Portable (Windows)

The portable zip runs from wherever you unpack it, a USB drive included, and keeps everything it writes in the `data` folder beside `rowel.exe`: nothing goes to your user profile or the registry. To update, quit Rowel and unpack the newer zip over the old copy; Rowel tells you when there is one. A portable copy leaves out what would leave something on the computer it runs on: automatic updates, Windows Hello unlock, the browser extension and agents, and the `rowel` command. It needs the WebView2 runtime, which Windows 11 has built in.

## Get started

1. **Open Rowel** and choose **Start fresh**. If you already use Rowel on another device, pick **Continue with a cloud account** instead. On desktop you can also choose **Restore from a backup file** (`.rowel`).
2. **Choose a master password** and type it a second time. Then make a recovery kit, a code you write down that opens your vault if you ever forget the password. On supported devices you can then turn on Touch ID, Face ID or Windows Hello.
3. **Bring your items in:** go to Settings → Import and drop in an export from your old password manager or browser. Or add your first login, card, SSH key or bank account by hand.
4. **Optional:** connect Google Drive, Dropbox or a WebDAV server in Settings to keep your devices in sync. iCloud is offered too on iPhone, and on Mac builds whose signature carries Apple's iCloud entitlement; on a computer, so is a folder you pick.

## Why I'm building this

I believe basic personal security should be available to everyone, for free. Nobody should have to pay a monthly subscription just to keep their passwords and secrets encrypted and safe.

So Rowel is free and open source for personal and family use, and it will stay that way. No trial, no locked "premium" vault, no account.

Down the road there may be a paid option for professional teams that need extra features. That's how the project can keep going, and it will never take anything away from the free app.

- Alex

## Why Rowel

1. **No account, no backend.** Your vault is encrypted files on your own disk, and it works fully offline. There's nothing to sign up for and no server that could be breached.
2. **Built for developers.** SSH keys (with fingerprint randomart, and Ed25519 keys generated in the app), API keys with environment and scopes, and whole `.env` files are their own item types, not notes you've pasted in.
3. **Switch in a few clicks.** Move in from Apple Passwords (iCloud Keychain), 1Password, LastPass, Bitwarden, KeePass (CSV export), Enpass, Chrome, Safari or any FIDO CXF export, and bring your one-time codes from Google Authenticator (screenshots of its transfer QR codes), Aegis or 2FAS. Point Rowel at your export and it brings your items over, with a report for anything it couldn't import. A one-time code goes onto the login it belongs to when you already have one.
4. **Bring your own cloud.** Each lockbox syncs to your Google Drive, Dropbox or iCloud as one encrypted file, and Rowel can only reach its own app-scoped storage there. It can also sync to a folder on any WebDAV server, such as Nextcloud, ownCloud or a Synology, signed in with a user name and an app password, on a computer or a phone. On a computer it can sync to a folder you pick instead, for Syncthing, a network share or any tool that copies a folder, and no server is contacted at all. Edits from different devices merge item by item on their own: there are no conflict dialogs, and when two devices change the same item, the newer edit wins.
5. **Encrypted even while open.** The vault is encrypted on disk, and each item is sealed a second time inside it. The list and search work without unsealing anything. The Rust core unseals items when it needs them, which includes checking your passwords for Health after an unlock, and the app's interface gets an item's secrets only when you open that item or copy from it.
6. **Lockboxes.** One vault, one master password, divided into lockboxes such as Personal, Work or Clients. Each lockbox is kept in its own encrypted file and can sync to its own cloud account. Search reaches the other lockboxes too, and an item moves or copies to another lockbox whole, with its files, password history and passkeys. Autofill in the browser and on iOS fills from all your lockboxes, whichever one is open, unless you turn a lockbox's fill switch off.
7. **Private sharing by link.** Share one item through an encrypted link that expires in 24 hours and can be revoked. The key lives only in the link. Sharing works from a lockbox synced to Google Drive, and the recipient opens the link in Rowel.
8. **Scan to fill.** Take a photo of a card or passport and Rowel reads it on your device to fill in the fields. Nothing gets uploaded. Available on macOS, Windows and iOS.
9. **Releases you can verify.** Every installer comes with proof of how it was built, the macOS app is signed and notarized, the Linux packages are signed with the project's OpenPGP key, and updates install only if their signature checks out. The Windows installer isn't code-signed yet, so check that one with its build provenance. See [Verifying a release](#verifying-a-release).

<img width="1012" alt="Rowel credit card view — card list and masked card details" src="docs/screenshots/card-view.png">

### And all the essentials

- Logins, credit cards, identities and documents, secure notes, and file attachments
- Custom items from templates (bank accounts, Wi-Fi networks, software licenses, crypto wallets, memberships, servers, databases and addresses) or from scratch, with typed fields (text, secret, multiline, date, URL, e-mail, phone) on every item
- Duplicate any item into a new one
- Passkeys and TOTP codes, set up by pasting the secret or reading the site's QR code from a screenshot or a photo, plus a password and passphrase generator
- Health: a report on weak, reused and breached passwords, with the items that share a password listed together; each flagged item says what is wrong with it and offers a new password; an optional private breach check that never sends your password; and on the desktop, a check of this computer for secrets kept in plain text: `.env` files in folders you choose, which move into Rowel with placeholders left in their place, and SSH keys with no passphrase
- Browser autofill and passkeys for Chrome, Edge, Brave, Vivaldi and Firefox, plus Safari on macOS ([details](docs/browser-extension.md)). A login can hold several websites, each filled on the whole site, on its exact host only, or never. Passkeys are on by default from extension 0.1.1; an earlier install turns them on in the extension's options. A site that offers passkey autofill gets your Rowel passkey in its sign-in field's list, and on a Mac with Touch ID on, the extension's Unlock button unlocks Rowel without leaving the browser
- iOS AutoFill for passwords and passkeys, unlocked with Face ID (passkeys need iOS 17 or later)
- Agents: Claude Code, Codex, Cursor and agentic browsers use your logins and API keys through grants you approve, with a readable audit log in Settings › Health ([details](docs/agents.md)). Rowel never hands the agent the value, but an agent with a grant can test guesses at it, which finds a six-digit PIN or a dictionary password and not a generated key. A command you approve to run with a key does receive it, so approve only command lines you would run yourself
- An SSH agent for `ssh` and git commit signing, off by default: the keys stay in the vault, and every signature is a grant you approve or a rule you wrote ([details](docs/ssh-agent.md))
- Touch ID, Face ID or Windows Hello unlock
- Locks itself when you're inactive and clears copied secrets from the clipboard
- Export to CSV, FIDO CXF, or Bitwarden-compatible JSON, plus encrypted backups, which on desktop can be made automatically once a day into a folder you choose
- Move to a new device by signing in to your cloud account, or on desktop by restoring a backup file
- A recovery kit: a code you keep on paper that opens your vault if you forget your master password, and stops working when you replace it or change the password
- Master-password changes are crash-safe, and an interrupted one rolls back
- Auto-updates on desktop, 10 languages, command palette

## How it works & security

Your vault is everything your master password opens. Each lockbox in it is an encrypted SQLite database (SQLCipher) on your own device, and each item is sealed again inside it in an application-level AEAD layer. No backend holds your secrets. All cryptography lives in the Rust core, and the app's UI never sees your master key. Sync uploads each lockbox to your cloud as one encrypted file. The terms the code uses are in [docs/development.md](docs/development.md#vocabulary).

- [`docs/threat-model.md`](docs/threat-model.md): what Rowel defends against, and what it doesn't
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability
- [`docs/browser-extension.md`](docs/browser-extension.md) and [`docs/safari-extension.md`](docs/safari-extension.md): browser autofill
- [`docs/agents.md`](docs/agents.md) and [`docs/cli.md`](docs/cli.md): AI agents using logins and API keys through grants, and the `rowel` command line tool
- [`docs/ssh-agent.md`](docs/ssh-agent.md): the SSH agent, whose every signature is a grant
- [`docs/server-api.md`](docs/server-api.md): the API the app and the command line tool speak to a Rowel Server, the separate product a company runs for its agents' org lockboxes. Your personal vault never touches it

## Verifying a release

Every release is built in GitHub Actions and ships with supply-chain evidence:

- **SLSA build provenance** — each installer is attested with
  [`actions/attest-build-provenance`](https://github.com/actions/attest-build-provenance)
  (keyless OIDC signing). You can prove an installer was built by this repo's
  workflow, from this source, with the [GitHub CLI](https://cli.github.com):

  ```bash
  gh attestation verify ./Rowel_amd64.AppImage --repo fwdai/rowel
  ```

  (works for the `.dmg`, `-setup.exe`, `.deb`, `.rpm` and `.AppImage`
  assets — point it at whichever you downloaded, versioned name or not: the
  version-free copies are the same bytes and are attested as well — and for
  the standalone command line tool archives and the browser extension zips).

- **Linux package signatures** — the `.deb`, `.rpm` and `.AppImage` each have
  a detached OpenPGP signature on the release, named after the version-free
  file (`Rowel_amd64.deb.asc`) and valid for the versioned one too, which is
  the same bytes. It is made with the project's release key,
  [`docs/rowel-release-key.asc`](docs/rowel-release-key.asc) (fingerprint
  `BC58 FA7A 2B7C 5983 A966  411C 0180 435A B164 75B9`):

  ```bash
  curl -fsSLO https://raw.githubusercontent.com/fwdai/rowel/main/docs/rowel-release-key.asc
  gpg --import rowel-release-key.asc
  gpg --verify Rowel_amd64.deb.asc Rowel_amd64.deb   # "Good signature"
  ```

  The `.rpm` carries the signature inside as well. Import the key once and
  `rpm`, `dnf` and `zypper` check it themselves:

  ```bash
  sudo rpm --import rowel-release-key.asc
  rpm --checksig Rowel_x86_64.rpm                    # "digests signatures OK"
  ```

- **Checksums** — `SHA256SUMS` lists the command line tool archives and the
  extension zips, for checking a download where `gh` is not at hand
  ([`docs/serve.md`](docs/serve.md#installing-the-command-line-tool)).

  Releases up to and including `v1.0.0-alpha.6` were built before the project
  moved from `swiftyapp/swifty` to `fwdai/rowel`, so their provenance names the
  old repository. Verify those with `--repo swiftyapp/swifty` instead.

- **CycloneDX SBOM** — every release attaches `rowel-rust.cdx.json` (the full
  Rust dependency graph) and, when available, `rowel-js.cdx.json` (the
  frontend). Feed them to any CycloneDX-aware scanner (e.g. `grype sbom:./rowel-rust.cdx.json`)
  to audit the exact dependencies a build shipped.

- **Update signature** — the auto-updater only installs updates signed with the
  project's minisign key (public key in `src-tauri/tauri.conf.json`); the
  matching private key is never in this repository.

The Rust toolchain (`rust-toolchain.toml`) and the bun version are both pinned,
so every release is built with the same toolchain.

## Building from source

Rowel is a [Tauri 2](https://v2.tauri.app) app with a Rust core and a React + TypeScript frontend. For a quick start:

```bash
git clone https://github.com/fwdai/rowel.git && cd rowel
bun install && bun run tauri:dev
```

Everything else, including prerequisites, tests, the iOS AutoFill build, the Google OAuth setup for your own builds, update signing, and how to extend Rowel, is in [docs/development.md](docs/development.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first, and report security issues privately as described in [SECURITY.md](SECURITY.md).

<a href="https://github.com/fwdai/rowel/graphs/contributors"><img src="https://opencollective.com/rowelapp/contributors.svg?width=890&button=false" /></a>

## Support

❤️ it? Then ⭐️ it on GitHub or tell a friend. You can also support development:

[![Buy me a Coffee](https://img.shields.io/badge/PayPal-Buy%20me%20a%20Coffee-blue)](https://www.paypal.me/alchaplinsky)
[![Financial Contributors on Open Collective](https://opencollective.com/rowelapp/all/badge.svg?label=financial+contributors)](https://opencollective.com/rowelapp)

**Individuals**

<a href="https://opencollective.com/rowelapp"><img src="https://opencollective.com/rowelapp/individuals.svg?width=890"></a>

**Organizations** (your logo shows up here with a link to your website. [Contribute](https://opencollective.com/rowelapp/contribute))

<a href="https://opencollective.com/rowelapp/organization/0/website"><img src="https://opencollective.com/rowelapp/organization/0/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/1/website"><img src="https://opencollective.com/rowelapp/organization/1/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/2/website"><img src="https://opencollective.com/rowelapp/organization/2/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/3/website"><img src="https://opencollective.com/rowelapp/organization/3/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/4/website"><img src="https://opencollective.com/rowelapp/organization/4/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/5/website"><img src="https://opencollective.com/rowelapp/organization/5/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/6/website"><img src="https://opencollective.com/rowelapp/organization/6/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/7/website"><img src="https://opencollective.com/rowelapp/organization/7/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/8/website"><img src="https://opencollective.com/rowelapp/organization/8/avatar.svg"></a>
<a href="https://opencollective.com/rowelapp/organization/9/website"><img src="https://opencollective.com/rowelapp/organization/9/avatar.svg"></a>

## License

The apps are free software under the [GNU General Public License v3.0](LICENSE):
the desktop and iOS apps (`src/`, `src-tauri/src/`), the browser extension
(`extension/`, a fork of the GPL KeePassXC-Browser) and everything else in this
repository not listed below.

The Rust library crates under `src-tauri/crates/` (`rowel-core`,
`rowel-broker`, `rowel-autofill`) are licensed under
either the [MIT License](src-tauri/crates/core/LICENSE-MIT) or the
[Apache License, Version 2.0](src-tauri/crates/core/LICENSE-APACHE), at your
option, so that any program can link them. Each crate carries both license
files and names them in its `Cargo.toml`.

Contributions are accepted under the license of the part they touch, with a
Developer Certificate of Origin sign-off (see [CONTRIBUTING.md](CONTRIBUTING.md)).
