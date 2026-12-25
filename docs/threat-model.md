# Rowel threat model

Rowel is a local-first secrets manager for macOS, Windows, Linux and iOS. This
document states what it protects, what it does not, and how keys and secrets
move through it. It describes the code on `main`.

Source paths without a prefix are relative to `src-tauri/src/` (the app) or
`src-tauri/crates/core/src/` (the core crate).

## Summary

### What is protected

- **Data at rest.** Each lockbox is a SQLCipher database: AES-256 over the
  whole file with per-page authentication. Inside it, every item is sealed
  again, whole, with AES-256-GCM under a second key. A stolen device, disk
  image, file backup or cloud copy is ciphertext.
- **The key.** One Argon2id derivation (64 MiB, 3 passes, 4 lanes, 32-byte
  random salt) turns the master password into the master key. The key is
  held in the Rust process while the vault is unlocked and zeroized on lock.
  The app sends neither the key nor the password anywhere and stores neither
  in the clear. Three opt-in features store the key: biometric unlock keeps it
  in the OS keychain behind the OS biometric gate, the headless broker
  (`rowel serve`) can read it from a key file its operator creates, and a
  recovery kit keeps it sealed under a random 128-bit code the user writes
  down ([The recovery slot](#the-recovery-slot)).
- **The interface.** The UI is a webview that never holds the key. It gets
  metadata columns for the list, and one decrypted item when the user opens
  it or copies a value from it in the list. Its CSP allows no remote origin,
  so it makes no network request.
- **The session.** The vault locks after 60 seconds of inactivity by default,
  and on desktop whenever the OS locks, sleeps or switches user. On desktop a
  lock also clears a secret Rowel put on the clipboard. On iOS it does not:
  see "What is not protected".
- **Sync.** Optional. A lockbox is uploaded to the user's own Google Drive,
  Dropbox, iCloud or WebDAV server as one encrypted file, or written as that
  file to a folder on the computer the user picks. The provider never
  receives the master password or a key, and a file written without the key
  fails authentication. A WebDAV server does receive the user name and
  password it is signed in to with, on every request.
- **Updates.** Desktop updates are minisign-signed and verified against a
  public key compiled into the app. A verified update is applied at the next
  launch. The app does not relaunch itself. With "Install updates
  automatically" off in Settings › General, a new version is only announced
  and nothing is downloaded until the user asks for it.
- **Agents.** Rowel never hands an AI agent a secret value, though an agent
  can test guesses at one it holds a grant on
  ([residual risks](#residual-risks-with-agents)). Each use needs a grant
  that a person approved or a standing rule covers, limited to one item, one
  place and one mode, and is written to a hash-chained log. The SSH agent
  releases a signature under the same terms, never the key.
- **No backend for the lockboxes a user makes.** They need no account, and
  no server holds them or their keys. Org lockboxes are the exception, listed
  under "What is not protected". There is no telemetry. Every host the app
  contacts is listed [below](#outside-hosts).

### What is not protected

- **A compromised operating system.** Code running as root or an
  administrator can read process memory while the vault is unlocked. Code
  running as the user can alter the binary or inject into the webview, and
  can read that memory where the
  [process hardening](#process-hardening) does not hold.
- **Keyloggers and screen capture.** A typed master password and a displayed
  secret can be recorded. On macOS and Windows the window asks to be left
  out of screen captures. Windows honours that for its capture APIs; recent
  macOS often does not ([Screen capture](#screen-capture)).
- **A coerced or observed unlock.** With biometric unlock on, whoever passes
  the OS biometric gate on that device opens the vault.
- **A known or weak master password.** Without a recovery kit the password
  is the only root of trust. There is no second factor on the encryption.
  Against a stolen database, the only bound on guessing is Argon2id's cost
  per guess.
- **A found recovery code.** With a kit, its code is a second root of trust:
  it opens the vault without the password. Someone holding the sheet needs a
  copy of the vault too (the device, a backup, or access to the cloud
  account), and nothing else. There is nothing to guess: the code is 128
  random bits. Replacing or removing the kit, or changing the master password,
  ends it for what is written afterwards, in every lockbox on the device that
  does it and on every device that has followed: not even write access to the
  cloud account lets an ended code take such a device back to a key it opens.
  A copy taken before stays open to that code, a device that does not hold the
  lockbox yet can be served one, and a lockbox the change did not reach keeps
  the code ([The recovery slot](#the-recovery-slot)).
- **The clipboard while a secret is on it.** Other apps can read it until it
  is cleared. On iOS a lock does not clear it: a copied secret stays until
  the expiry set when it was copied, which is the chosen timeout, or 24
  hours when the timeout is "Never".
- **Physical memory attacks** (cold boot, DMA) against an unlocked session,
  and key material the OS wrote to swap or a hibernation file while it was
  unlocked ([In memory](#in-memory)).
- **An org lockbox, from the company's Rowel Server.** A company that runs a
  Rowel Server can hand its members org lockboxes. The server stores them
  and holds their keys, so it can read them, and a breach of it exposes
  them. A member signs in to that server with a company account. This is by
  design and is said in the app when one is added. It never applies to a
  lockbox the user made. ([Org lockboxes](#org-lockboxes))

Details are in [What Rowel does not defend against](#what-rowel-does-not-defend-against).

### Known residual risks

Each of these is described in the section named.

- **Metadata is single-layer.** Titles, tags, the hosts of every website of a
  login and a custom item's template are plaintext columns inside the
  SQLCipher database. Whoever holds the database key reads them without the
  second layer. ([What sits on disk](#what-sits-on-disk))
- **Some copies of an unsealed item are not overwritten.** Unsealing an item
  puts all of its fields in the Rust process's memory in plaintext. The core
  overwrites the item and the JSON it was read from when it is done with
  them, but not the copies the JSON parser, the webview, the IPC layer and
  the operating system make. Those can stay in memory after the item's use,
  and after a lock. ([In memory](#in-memory))
- **The unlock throttle is local.** The failed-attempt counter is a plaintext
  file beside the database. It limits guessing through the app only, and each
  lockbox has its own counter. ([Unlock throttling](#unlock-throttling))
- **A sync run outlives a lock.** A run in flight holds its own key copies
  until its thread ends, and a run has no overall deadline.
  ([Lock](#lock))
- **The master password outlives the unlock by up to 60 seconds plus one
  download** when the vault syncs, so that it can be tried against the
  account's other lockboxes. ([Unlock](#unlock))
- **Google Drive writes are not conditional.** Two devices pushing at once
  can cross, and the later write replaces the earlier until the next sync
  merges them. Dropbox and iCloud writes are compare-and-swap. A folder's
  write is checked against the file's hash just before it lands. That is a
  check and then a rename, so two devices writing one shared folder in the
  same instant can cross as two Drive uploads can, and a file-sync tool
  carrying the folder keeps one write as the pack and the other as a conflict
  copy. Either way the next sync merges them.
  A WebDAV write is conditional on the file's strong ETag; on a server that
  gives none, or only weak ones, it is not, as on Drive.
  ([Cloud sync](#cloud-sync))
- **Provider revision history.** Whoever controls the cloud account can put
  back an old copy of a lockbox. A copy older than 90 days brings back items
  deleted since. After a master-password change, old revisions stay sealed
  under the old password. ([Rollback](#rollback-through-a-providers-revision-history))
- **An ended recovery code, with access to the account.** A device that has
  not followed the change that ended the code is still on the key it opens,
  and a lockbox created there meanwhile is given that code and keeps it. So
  does a lockbox the device making the change does not hold. Reading the
  account is enough to open those. Someone who can also write to it can serve
  an old copy of a lockbox to a device that does not hold it yet, and read
  what that device then writes. Devices that have followed refuse the old
  copy. ([What an ended code can still do](#what-an-ended-code-can-still-do))
- **A share link is a bearer secret.** Anyone holding it can open the share
  until the file is deleted. The 24-hour expiry is enforced by Rowel clients.
  The key in the link still decrypts the file for as long as it exists.
  ([Sharing a secret](#sharing-a-secret))
- **The browser extension has no per-site prompt** while a person drives the
  browser. A compromised browser profile or a malicious extension holding the
  association key can request logins URL by URL, from the open lockbox and
  from every lockbox that fills beside it.
  ([The browser extension](#the-browser-extension))
- **Anything that reaches the extension host can put up the biometric
  prompt** while the vault is locked, on macOS: one at a time, with a pause
  after each dismissal. Passing it unlocks the vault as an unlock in the app
  does. ([Unlocking from the browser](#unlocking-from-the-browser))
- **Agent modes that hand the value on.** In `env` mode the approved command
  receives the real value. In `body` mode the approved endpoint receives it as
  data. Output redaction is best effort. ([Agents](#agents))
- **The SSH agent answers every program running as the user.** It names
  the program, but cannot tell one from another, and a standing rule lets
  each of them sign what the rule names. A signature whose purpose it cannot
  read is asked for blind. ([The SSH agent](#the-ssh-agent))
- **The audit log is unsigned.** Whoever holds the lockbox key can rewrite a
  writer's chain and recompute it. ([The audit log](#the-audit-log))
- **Two requests reveal something about the vault's contents.** A favicon
  lookup contacts each saved website's host (a URL field's too, once its
  item is open) and any host that site names for its icon or redirects to, and a passport item fetches its cover emblem
  from `rowel.app` by issuing country. Both are on by default; "Download
  icons" in Settings › Security turns both off.
  ([Outside hosts](#outside-hosts))
- **Platform gaps.** On macOS 15.4 and later a screen capture can include
  the window despite its request to be left out. On Windows a program
  running as the user can open the app's process and read its memory. On Linux a copied secret carries no
  concealment marker, there is no biometric unlock, and nothing keeps the
  window out of a screen capture. On iOS a lock does not clear a copied
  secret. ([Lock](#lock), [Process hardening](#process-hardening),
  [Screen capture](#screen-capture))

### Outside hosts

The webview makes no request. Unless a row says otherwise, the Rust core
makes the request, over HTTPS.

| Host | When | What it receives |
| --- | --- | --- |
| `github.com` and the hosts it redirects release downloads to | Desktop: two seconds after launch, and on a manual update check | A request for `latest.json`, then for the signed update: at once with "Install updates automatically" on (the default), otherwise only when the user chooses Install. Nothing about the vault. |
| The host of each saved website (an API key's base URL and a URL field among them), and any public HTTPS host that site's page names for its icon or redirects to (a CDN, for example) | While unlocked and with "Download icons" on in Settings › Security (the default), once per saved host per lockbox; a miss is cached for 7 days. | A request for the page, then for an icon, with a User-Agent that does not name Rowel. Never sent to an IP literal, a local-only name or an address that is not public. |
| `rowel.app` | While unlocked and with "Download icons" on in Settings › Security (the default), when a passport item is drawn: the emblem set's `version.json` at most every 6 hours, and one emblem per issuing country, then cached in the lockbox | The issuing country's three-letter code, in the URL path |
| `api.pwnedpasswords.com` | Only with Breach monitoring on in Settings › Health (off by default), each time the audit runs | The first 5 hex characters of each distinct password's SHA-1 hash, with response padding requested |
| `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` | Only when a lockbox is connected to Google Drive, a share is made, or a share link is opened | OAuth sign-in and token refresh, encrypted packs, encrypted shares. Opening a share sends the file id and a public API key. |
| `www.dropbox.com`, `api.dropboxapi.com`, `content.dropboxapi.com` | Only when a lockbox is connected to Dropbox | OAuth sign-in and token refresh, encrypted packs |
| iCloud, through CloudKit (the OS makes the connection) | Only when a lockbox is connected to iCloud | Encrypted packs, as records in the app's private CloudKit database |
| A WebDAV server address the user enters | Only when a lockbox is connected to it, from the connect on | The user name and password (HTTP Basic) with every request, encrypted packs and deletion markers, and the names of the files under its `Rowel/` folder. Plain HTTP only to this device itself; no redirect is followed. |
| A Rowel Server address the user enters | Only after connecting to a company's server | Sign-in, device enrollment, org-lockbox packs, approval answers. The command line in GitHub Actions also asks the runner's token endpoint for the workload token it presents. |
| The hosts an approved agent grant names | From `rowel proxy` (the command line), only while it serves that grant | The request the agent sent, with the granted value put in |
| The token URL the user enters on an API key item | From the app, only when a `token` grant resolves and no access token for that item is held | A `POST` with the refresh token (the item's key), the item's scopes as `scope`, and the client ID and client secret as HTTP Basic, or the client ID in the form when there is no secret. Only to a public HTTPS address, never an IP literal or a local-only name; redirects are not followed. |
| The relying party's `/.well-known/webauthn` | From the browser extension, during a passkey ceremony | A request with no credential |
| The local network | Only with nearby sync on and the vault unlocked | An mDNS advertisement, and TLS 1.3 connections (not HTTPS) to private addresses ([Nearby sync](#nearby-sync)) |

A lockbox synced to a folder contacts no host: the core reads and writes files
in the folder, and whatever carries it further (a file-sync tool, a network
share, a cloud drive's own client) is the user's choice and not the app's.

The OAuth consent page (`accounts.google.com`, `www.dropbox.com`) opens in
the system browser, not in the app. The extension inherits
KeePassXC-Browser's update check against `api.github.com`; it is hidden in
the options page and set to "never".

## Contents

- [Terms](#terms)
- [Architecture](#architecture)
- [What sits on disk](#what-sits-on-disk)
  - [Key derivation](#key-derivation)
  - [Unlock throttling](#unlock-throttling)
  - [Passkeys](#passkeys)
  - [Attachments](#attachments)
  - [Password history](#password-history)
- [Key lifecycle](#key-lifecycle)
  - [Unlock](#unlock)
  - [In memory](#in-memory)
  - [Lock](#lock)
  - [Biometric unlock](#biometric-unlock)
  - [One master password for every lockbox](#one-master-password-for-every-lockbox)
  - [A master-password change on a synced lockbox](#a-master-password-change-on-a-synced-lockbox)
  - [The recovery slot](#the-recovery-slot)
  - [What an ended code can still do](#what-an-ended-code-can-still-do)
- [The running app](#the-running-app)
  - [Process hardening](#process-hardening)
  - [Screen capture](#screen-capture)
- [Starting and importing](#starting-and-importing)
- [Cloud sync](#cloud-sync)
- [Automatic backups](#automatic-backups)
- [Other network requests](#other-network-requests)
- [What Rowel defends against](#what-rowel-defends-against)
- [Sharing a secret](#sharing-a-secret)
- [Nearby sync](#nearby-sync)
- [The browser extension](#the-browser-extension)
- [Agents](#agents)
- [iOS AutoFill](#ios-autofill)
- [Android](#android)
- [Quantum-vulnerable cryptography](#quantum-vulnerable-cryptography)
- [What Rowel does not defend against](#what-rowel-does-not-defend-against)

## Terms

- **Vault**: everything the master password opens on a device.
- **Lockbox**: a compartment of the vault (Personal, Family, Work). Each is
  its own SQLCipher database with its own key, and one is open at a time.
  The code calls it a *workspace* (`workspace.rs`, `workspaces.json`).
- **Item**: a login, card, note, identity, SSH key, API key or env file. The
  code calls it an `Entry`.
- **Master password**: the one password that opens the vault.
- **Pack**: the file a lockbox syncs or is backed up as (`.rowel`): a
  plaintext KDF descriptor followed by a SQLCipher snapshot.
- **Primary lockbox**: the lockbox whose key also unwraps every other
  lockbox's key on the device.

The same list for contributors is in
[development.md](./development.md#vocabulary).

## Architecture

### The process split

Rowel is a Tauri 2 app: a Rust core and a system-webview frontend
(React/TypeScript). All cryptography and key handling are in Rust. The webview
reaches the core through a fixed, enumerated list of commands (`lib.rs`). It
receives non-secret item metadata for the list (the open lockbox's, and for a
search the other lockboxes' too: see
[One master password for every lockbox](#one-master-password-for-every-lockbox))
and, on reveal, one decrypted item of the open lockbox.

The vault is a set of encrypted SQLite databases under the OS app-data
directory, one per lockbox. On iOS they are in the App Group container (see
[iOS AutoFill](#ios-autofill)). For a lockbox the user makes there is no
account and no backend that holds it or its key. An org lockbox is the
exception: a company's Rowel Server stores it and holds its key (see
[Org lockboxes](#org-lockboxes)).

### The webview

The CSP is in `src-tauri/tauri.conf.json`:

```
default-src 'self'; script-src 'self'; style-src 'self';
img-src 'self' data: blob:; connect-src 'self'; object-src 'none';
frame-src blob:; base-uri 'none'
```

- No directive allows `'unsafe-inline'`. The two `<style>` blocks in
  `index.html` run under the per-load nonce Tauri adds to `style-src`.
- `blob:` is allowed for images and frames only. The attachment preview shows
  a picture, or a PDF in the engine's own viewer, through an object URL of
  bytes the webview already holds. WebKit's `'self'` does not match `blob:`.
- External links open through the OS, and only for `http` and `https` URLs
  (`opener:allow-open-url` scope in `capabilities/default.json`). The scope
  exists to refuse `file:`, `javascript:` and custom schemes. Plain `http` is
  kept because routers and intranet logins have no other address.

### File access

Ten commands read a file path the webview names:

| Command | Reads |
| --- | --- |
| `scan_image` | a photo of a card or identity document |
| `scan_otp_qr` | a picture of a one-time code's QR code, for the login editor |
| `read_env_file` | a `.env` file |
| `attachment_add` | a file to attach |
| `import_entries` | another password manager's export |
| `import_qr_images` | pictures of an authenticator app's QR codes |
| `import_swftx` | a legacy backup, merged into the open lockbox |
| `setup_restore_from_file` | a `.rowel` backup, restored on a fresh install |
| `setup_restore_from_legacy` | a `.swftx`, made the vault of a fresh install under its own password |
| `workspace_restore_from_file` | a `.rowel` backup, restored as a lockbox beside the open one |

None trusts the path. A path is readable only if it carries a *grant*
(`PathGrants`, one-shot, consumed on use), and a grant is made only by an
event the core itself observes:

- the OS file dialog, run from Rust (`pick_file`, or `pick_files` for several
  files at once). The webview holds no `dialog:allow-open` permission to open
  one of its own;
- an OS drag-and-drop onto the window;
- the OS opening a `.rowel` or `.swftx` with the app (`opened.rs`).

**Lifetime.** A grant made while a lockbox is open lasts until it is spent or
that lockbox stops being the open one (a lock, a switch, or a lockbox created
or restored in its place). A grant made with nothing open lasts until it is
spent or the lockbox opened next stops being the open one. A choice that
arrives after its lockbox stopped being the open one, such as the answer to a
dialog opened earlier, grants nothing.

**Purpose.** A grant carries what it was made for: the picker's kind (`image`,
`env`, `attachment`, `import` or a backup; `importImages` is an `import` grant
under the image filter), the file's kind for a drop, or a
backup for a file the OS opened. Each reader spends only a grant of its own
purpose, so a path chosen in an env-file dialog cannot be read by
`scan_image` or `scan_otp_qr`. The exception is a drop, which `attachment_add`,
`import_entries`, `import_qr_images`, `import_swftx`, `setup_restore_from_file`,
`setup_restore_from_legacy` and `workspace_restore_from_file` may also spend:
the file was handed to the app itself, and each of those takes the file into
the vault and returns no more of it than the kind's own reader would.

**Spending.** An import's preview, and a backup read again after a mistyped
password, check the grant without spending it. The write or restore that
succeeds spends it. The session epoch is re-checked after the read, so a lock
or a lockbox switch mid-read discards the bytes.

**Classification.** After the grant check the file is classified: the
extension against a fixed image list (`scan/mod.rs`), the `.env`
name-or-parse check and a 1 MiB cap (`commands/env.rs`). This is a sanity
check on a file the user chose. The grant is the authorization.

### Secrets in plain text on this computer

Desktop only. Health's "On this computer" (`plaintext/`,
`commands/plaintext.rs`) reads files the user never picks one by one, so it
works without grants. Its limits:

- **When.** A check (`plaintext_scan`) runs when the user asks for one, and
  the first time Health opens in a session with at least one folder listed.
  Nothing is scheduled. It runs only while a lockbox is open.
- **What a check reads.** `.env` and `.env.*` files, except `.example`,
  `.sample` and `.template` ones, under the folders the user listed. Each
  folder is walked six levels deep. The walk skips `node_modules`, `target`,
  `dist`, `build`, `vendor` and every dot-folder, and follows no symlink
  (`plaintext/walk.rs`), the listed folder itself included: one that has
  become a link, or has come to hold the home folder, is passed by. A check
  also reads the regular files at the top of `~/.ssh`, and reports the
  private keys among them that open without a passphrase, the older PEM
  forms (`BEGIN RSA PRIVATE KEY` and its EC and DSA kin) included. Each file
  is read whole, up to 1 MiB. Nothing of the open lockbox is read.
- **The folder list.** It is kept in `settings.json` (`scanFolders`), and only
  Rust adds to it. `plaintext_add_folder` runs the OS folder dialog itself and
  refuses a link, the home folder and any folder above it, with the links on
  the way to each resolved. `set_settings` refuses a
  patch that names `scanFolders`, so the webview cannot point a check
  anywhere. `plaintext_remove_folder` can only take a folder off.
- **What the webview is told.** For each file: its path and kind. For a
  `.env`, also the names of the variables that hold a value, and whether the
  file can be moved. It is never told a value, a comment or any key material.
  A name is read from no line after a value that runs over several lines,
  where a line of key material can have the shape of an assignment.
- **Acting on a finding.** `plaintext_move_env` and `plaintext_reveal` take a
  path from the webview. Each acts only on a file the last check found in
  this session, and a move only on one found as a `.env` (`Findings`, keyed
  by the session epoch, so a lock or a switch voids it). When two checks
  overlap, the one that began last is the one kept: it is the one the webview
  shows. Before a move, the file is read again. The move is refused if the
  file is no longer a regular file, or if its bytes differ from what the
  check read.
- **Writes.** `plaintext_move_env` is the only command that writes a file
  outside the app's data directory. It holds the session lock throughout.
  First it writes an `env` item holding the file's text whole, without the
  byte order mark if it had one. Then it replaces the file atomically with a
  generated one: one `NAME=rowel://…` placeholder line for each variable the
  file set, and nothing else (`atomic_write_private`: a temporary file in the
  same folder, renamed over the original). No comment and no value of the
  original stays on disk. The new file is readable by its owner alone, `0600`
  or an owner-and-SYSTEM DACL, whatever the original allowed: a rename cannot
  carry over the original's group, ACL or extended attributes, so nothing is
  granted in their place. The placeholders name the item by its id and the
  lockbox by its vault id, which a resolve accepts for the lockbox whose data
  carries it and for no other (`agents::engine`, `Lockbox::is_named`). An
  edit saved between the read and the rename is written over; it is in
  neither the item nor the file. No backup is left: the item is the copy. If
  the item cannot be written, the file is not touched. If the file cannot be
  replaced, the item is moved to the trash and purged, and the same move can
  be asked for again.
- **Keys.** An SSH key is reported and never copied or changed: nothing
  serves a key from Rowel, so the file has to stay where SSH reads it.
  `plaintext_reveal` asks the OS file manager to show it, and the row gives
  the `ssh-keygen -p` line that puts a passphrase on it.

### Bytes without a path

`scan_image_bytes`, `scan_otp_qr_bytes` and `attachment_add_bytes` read no
path. They take bytes
the webview already holds, such as the photo a phone camera just took through
`<input type="file" capture>`, as the request's raw body (or a JSON array of
the same bytes when Tauri falls back to its `postMessage` IPC). For an
attachment, the item and file name travel as headers. No grant applies
because the bytes are data the webview had anyway. The result is the
recognized fields, a one-time code's link, or a sealed file under a name cut
to its last path component. The phone's photo library and Files app go through `pick_file`
and a grant.

Zeroizing here covers the Rust working copy only. The command clones the body
and zeroizes that clone and the recognized text once parsed. The IPC body
Tauri holds, the `NSData` copy Vision decodes and the webview's own buffers
are dropped, not scrubbed.

### QR codes

The login editor's one-time-code field reads the QR code in a picture
(`scan_otp_qr`, `scan_otp_qr_bytes`, `scan_otp_qr_clipboard`,
`commands/tools.rs`): a picked file, a phone camera's photo, or on desktop
the picture on the clipboard. The clipboard's picture is read by Rust
through the clipboard plugin when a paste carries no text, so it never enters
the webview. Each runs on an unlocked lockbox only and re-checks the session
afterwards.

Pictures are read in memory (`scan/qr.rs`): by Apple's Vision framework on
macOS and iOS (`scan/qr_apple.rs`), on-device as the card scanner's text
recognition is, and by the pure-Rust `rqrr` decoder everywhere else and for
the clipboard's picture. A picture of more than 50 million pixels is refused
on every path, since reading one costs memory by its pixels and a small file
can describe an enormous picture: by its header before anything decodes it
for PNG, JPEG, TIFF and BMP, and once Core Image has opened it for the formats
only Apple's decoders read. They are not written, cached or logged, and
nothing leaves the device.
What returns to the webview is the first `otpauth://totp` link found, with the
issuer and account it names, which the field then holds as its value, as it
would a pasted link; nothing is stored until the login is saved. A code that
is not such a link returns only that it is not, and a counter-based (HOTP)
link is refused. The file bytes, the greyscale copy and the decoded text are
`Zeroizing`; Vision's copies, the image decoder's buffers, `rqrr`'s internal
copies, the clipboard plugin's picture and the IPC body are dropped, not
scrubbed.

## What sits on disk

Each lockbox is a SQLite database sealed with SQLCipher (`vault.db`,
`store/`, `rusqlite` with `bundled-sqlcipher`). SQLCipher encrypts the whole
file with AES-256 and per-page authentication: page contents, the schema,
free pages and the write-ahead log. Nothing in it is readable without the
database key.

Inside the decrypted database:

- **Metadata columns.** The `entries` table keeps `id`, `kind`, `title`,
  `tags`, `url_host`, `created_at`, `updated_at` and `deleted_at` as plain
  columns, so the list and search work without unsealing anything. Beside
  them are columns derived from the payload at save time
  (`store/migrate.rs`): a card's network, whether a login has a passkey, an
  env file's name and variable count, a login's username, an identity's
  document type and issuing country, the hosts of every website of a login
  (`url_hosts`, not only the first one's), and a custom item's template id
  (`template`, such as `bank_account` or `wifi`). SQLCipher protects them at
  rest. They are not sealed a second time: whoever holds the database key
  reads them. The webview is sent them with the rest of the list's
  metadata, `url_hosts` for a login with more than one website, so the
  list's search finds a login by any of its websites. The hosts carry no
  match rule: which pages a website is filled on stays in the sealed
  payload.
- **The payload.** Each row carries a `payload` BLOB that the storage layer
  never inspects (`store/sqlite.rs`). The application seals it: the whole
  item is serialized to JSON and sealed as one AES-256-GCM value
  (`PayloadCipher::seal` in `crypto/vault.rs`). No field is sealed again on
  its own, a password, an OTP secret, a card PIN or a custom field marked
  concealed included; concealed is how a field is masked on screen and
  exported. The payload is ciphertext inside the decrypted database, and
  unsealing it yields every field at once. What unseals items, and when, is
  in [In memory](#in-memory). A custom item's fields, the ones a template
  laid out included, are in its payload, and only its template id is a
  plaintext column.
- **The legacy payload.** A database with no KDF sidecar, from before
  Argon2id, keeps its older format: the secret fields named in `secret_slots`
  (`crypto/mod.rs`) are each encrypted, then the whole item, all under keys
  derived from the one legacy secret. Unsealing undoes both steps together,
  so there too it yields every field at once.
- **Fields a newer build wrote are carried through edits.** A payload key
  this build does not know is read into the item and written back by every
  edit made in Rust (`Entry::unknown` in `models.rs`). A reveal does not send
  it to the webview, and a save from the webview takes it from the stored
  row (`Entry::keep_unknown`), so it stays sealed in the payload and never
  crosses the IPC boundary. Unknown keys inside a custom field or a website
  are part of that row, which the webview is sent and sends back. A share
  opened from a link drops the keys the receiving build does not know.
- **A payload is bound to its row.** Because metadata columns are readable
  inside the decrypted database, someone holding only the SQLCipher key could
  otherwise move one row's payload under another row's title and host.
  Payloads carry the item id as AEAD associated data, and every payload,
  including one sealed before the associated data existed, is checked after
  unsealing to carry the id of the row it came from
  (`crypto::PayloadCipher`). A payload moved between rows fails to open.
- **Freed content is zeroed.** The connection runs with `secure_delete` on. A
  "delete forever" (which empties the row's payload) or a reclaimed tombstone
  leaves zeros in the freed pages, and a purge checkpoints and truncates the
  write-ahead log so the page's previous image is not left there.
- **A rekey leaves no page under the old key.** A master-password change
  re-encrypts every page through `PRAGMA rekey`. In WAL mode the re-encrypted
  pages land in `vault.db-wal` while the main file still opens under the old
  key, so the rekey folds the WAL back and truncates it before returning
  (`store/sqlite.rs`). The checkpoint is verified: its busy column and its
  log and checkpointed counts must show every frame folded in. A failed
  checkpoint fails the rekey, which rolls the database back to the
  pre-change snapshot.
- **`meta`.** A key/value table holds app data such as the KDF descriptor.
  Schema versioning uses SQLite's `user_version`.
- **Image caches.** A `favicons` table holds one row per host (`host`, `uri`;
  a NULL `uri` records a miss, aged out by `fetched_at`), and an `emblems`
  table holds passport emblems per country (`favicon.rs`, `emblem.rs`). The
  lockbox's host list and countries are therefore encrypted with it, not
  spelled out in file names beside it. Reads and writes go through the
  session epoch the command captured when it started
  (`Session::store_at(epoch)`), so a lock or a lockbox switch during a lookup
  discards the result. A loose `icons/` directory left by an older build is
  removed at startup.

Metadata confidentiality rests on SQLCipher alone. The second layer keeps
each item's payload sealed until the Rust core unseals that item. It does not
hide metadata from someone who already has the database key.

**Writes.** Writes are per row and atomic (WAL mode): saving one item reseals
only that row's payload. A delete is a tombstone (`deleted_at` is stamped and
the row kept) so that sync can propagate it.

**File permissions.**

- On Unix the database file is created `0600` before SQLite opens it, in a
  `0700` directory, so it and the `-wal` and `-shm` files SQLite creates with
  the same mode never exist under the umask's default.
- On Windows the database file is created with a protected DACL granting
  the current user and SYSTEM alone (`owner_only.rs`), so nothing is
  inherited from the app-data directory. A database an older build left
  under the directory's permissions is narrowed to the same DACL each time
  it is opened. SQLite creates the `-wal` and `-shm` beside it with the
  directory's permissions, and each open narrows them once it has made
  them, so for the moment of an open they are as readable as the directory
  lets them be. The `-wal` holds pages encrypted like the database's, and
  the `-shm` an index of where they are. Other administrators of the machine
  are not granted access, but one can still take ownership of the files.
- Plaintext exports, saved `.env` files and the sealed sync-account files are
  written through `storage::atomic_write_private`: `0600` on Unix, and on
  Windows a protected DACL granting the current user and SYSTEM alone
  (`owner_only.rs`), supplied when the temp file is created.
- Every small state file beside the database (the KDF and lockout sidecars,
  settings, the biometric marker, the master-password proof record, the
  sync-account file) is written by atomic rename, so a crash leaves the
  previous complete file.
- The retired-keys list and the recovery slot (`vault.recovery.json`, see
  [The recovery slot](#the-recovery-slot)) are ciphertext, written the same
  way and owner-only.
- A portable copy on Windows keeps all of this in the `data` folder beside
  its executable (`layout::portable_root`), usually on a removable drive.
  Such a drive is commonly exFAT or FAT32, which store no access-control
  lists, so nothing above about file permissions holds there: whoever holds
  the drive reads every file on it, and what protects the vault is its
  encryption alone. The plaintext state files (settings, the lockout
  counter, the last-backup date, the master-password proof record) are
  readable to them as they are. On a drive that does store them (NTFS), the
  database of a portable copy is still left under the folder's permissions:
  the DACL above names one machine's account, and under it the vault would
  not open on the next machine the drive is carried to.

### Key derivation

From the master password the core derives one Argon2id master key: `m=64
MiB, t=3, p=4`, a fresh 32-byte random salt, the password fed in directly
with no pre-hash (`crypto/kdf.rs`). From the master key, `HKDF-SHA256` under
distinct labels derives independent subkeys (`crypto/vault.rs`):

- **The database key** (`sqlcipher-db-key`). SQLCipher opens the file with
  this raw key. A wrong password derives a wrong key, the open fails
  verification, and the app reports an invalid password.
- **The payload key.** Used directly as an AES-256-GCM key with a fresh
  random nonce per seal. It seals each item's payload, whole.
- **The attachment key** (`attachment-aead-key`). See
  [Attachments](#attachments).

One KDF pass covers all of them, and no subkey reveals another.

**The descriptor.** The parameters and salt must be readable before the
database can be opened, so they are in a plaintext sidecar beside it,
`vault.kdf.json` (`storage::KDF_SIDECAR_FILE`): an algorithm tag, three costs,
a salt, the key's generation once it has been rekeyed, and for a bound key
(below) the id of its lockbox and a nonce. `create_vault` writes it before the
database exists and `derive_key` reads it on every unlock. The same descriptor
is mirrored into `meta`, and it is the header of a `.rowel` pack, so another
device can derive the key for the snapshot inside.

**Bound keys.** A lockbox that has, or has had, a recovery kit is keyed by a
*bound* descriptor (`KdfParams::Argon2idBound`, tag `argon2id-bound`). Its
master key is not the Argon2id output but `HKDF-SHA256` of it, with the
lockbox's vault id, the key's generation and a random nonce as context
(`crypto::kdf::bind_master`). The nonce is fresh for every key, so no two
bound keys are the same, whatever they were made from. Such a master is good
for one lockbox at one generation. It says nothing about the Argon2id output,
the password, or any other bound master, and a descriptor with its id,
generation or nonce edited names a different key. That matters because a
recovery code hands out a master without the password
([The recovery slot](#the-recovery-slot)). A lockbox that never had a kit
stays on the plain `argon2id` descriptor, where the generation is a label that
does not enter the derivation. Once bound, a lockbox stays bound: every later
rekey keeps the id and takes the next generation
(`KdfParams::next_generation`). Bound generations are counted from the
lockbox's first bound key, which is generation 1 whatever the unbound
descriptor said: anyone who can write the account could have set that label,
to the last number there is if they liked, and left later keys no room to be
later.

**Where each derivation runs.**

- `session::create_vault` mints `KdfParams::default_argon2id`, writes the
  sidecar and derives the master key.
- `session::derive_key` re-derives it from the sidecar on every unlock.
- A restore derives from the descriptor in the pack's header. A pack from an
  account whose descriptor is bound to another id than the one it is filed
  under is refused.
- Making a recovery kit binds a key without a derivation: the salt and costs
  stay, the nonce is new and the generation is 1 (`KdfParams::bind`), and the
  new master comes from the one the device holds, so no password is needed.
  Binding the same key a second time, on this device or another, gives a
  different one. A lockbox made before vault ids existed is given one first,
  for its key to name.
- A password change writes fresh parameters with a new salt and the next
  generation, and keeps the old key in the retired-keys list (see
  [A master-password change on a synced lockbox](#a-master-password-change-on-a-synced-lockbox)).
  Replacing or removing a recovery kit does the same under the same password.
  An interrupted change rolls the database, the sidecar, the retired-keys
  list and the recovery slot the change ended back together.

**Legacy PBKDF2.** `PBKDF2-HMAC-SHA512` at 100,000 iterations over
`base64(SHA512(password))` is kept to read legacy `.swftx` backups and to
name the scheme of a database with no sidecar (an interim development build's
vault; no released build wrote one). Nothing new is sealed under it. A password
typed for a database whose sidecar is missing is not tried at all: without the
salt none can be checked, so the unlock fails as `KeyFileMissing`, which names
the file to put back. A sidecar-less vault cannot sync:
`SessionVault::capture` refuses a vault with no descriptor to put in the pack
header.

**Untrusted parameters are bounded.** A descriptor is read from things this
build did not write: a `.rowel` backup, a pack pulled from a cloud account,
the sidecar on disk. The Argon2 crate would accept a memory cost of 4 TiB.
`KdfParams` refuses costs past a ceiling (1 GiB, 64 passes, 64 lanes; 10
million PBKDF2 iterations) both when parsed and when derived from, so a
crafted header is an error, not an abort or a derivation that never returns.

### Unlock throttling

Three failed unlocks are free. Each one after that doubles the wait: 2 s, 4
s, 8 s, up to five minutes (`FREE_ATTEMPTS` and `MAX_DELAY_SECS` in
`auth.rs`). `commands::auth::unlock` refuses while a lockout stands, and a
successful unlock resets the counter. Only SQLCipher's wrong-key failure
counts. An I/O error, a schema-too-new refusal or a missing KDF sidecar does
not.

- **The state is a plaintext sidecar**, `vault.lock.json`, because a wrong
  password never opens the database the counter would otherwise be in.
- **It fails open where the file says nothing.** An absent sidecar, or JSON
  that does not parse, reads as "no lockout". A sidecar that cannot be read
  at all fails the unlock: `LockoutState::load` propagates the I/O error.
- **Every master-password prompt shares the counter.** An export, a password
  change and an agent grant's step-up all prove the password through
  `commands::vault_password::prove_session_password`, which reads and raises
  the same counter. The in-app confirmation of the master password proves it
  against the primary whichever lockbox is open (`verify_master_password`),
  under the primary's counter. None is a faster way to guess than the lock
  screen.
- **Proofs do not race.** Every proof of a password, an unlock included,
  holds the app's one setup step while it runs, so two never read the same
  count and overwrite each other, and the open lockbox does not change under
  one.
- **Each lockbox has its own counter**, and one master password opens them
  all. A device with several lockboxes allows that many times the tries.
- **A biometric unlock is not counted.** It guesses at nothing; the OS gate
  limits it. The one the browser extension can ask for is limited instead to
  one prompt at a time and a pause after a cancel
  ([Unlocking from the browser](#unlocking-from-the-browser)).

The throttle limits guessing through this app and nothing else. See
[Offline guessing](#offline-guessing).

### Passkeys

A login can hold WebAuthn credentials (`models::Passkey`, one per site
account). They are inside the sealed payload, in the item's `passkeys` list.
There is no passkey column or table, so a credential's private key has the
protection a password has. Sync carries them inside the opaque payload.

- **The private key stays in the core.** `passkey/` unseals a login, converts
  the stored PKCS#8 key to a COSE key in memory, signs and drops it. No
  command returns a private key to the webview: `reveal_entry` returns
  `Entry::redacted`, which blanks every passkey's `private_key`, and a share
  has its passkeys removed before it is sealed. The webview sees which site,
  which account and when the credential was made.
- **A save restores the key from the stored row.** An edit comes back from
  the webview without keys, so `save_entry` unseals the row it replaces and
  copies each `private_key` across, matched on `credential_id`
  (`Entry::restore_passkey_keys`). Only passkeys still on the incoming item
  are completed, in its order, so removing or reordering in the editor takes
  effect. A blank key whose credential id is not in the stored row is refused
  (`NotFound`).
- **A passkey key leaves the app only in an explicit export**: a `.rowel`
  backup, which is the encrypted lockbox snapshot, or Bitwarden JSON, which
  is plaintext and carries the key as base64url.
- **Exports ask for the master password again** (`export_vault`,
  `export_entries`). An unlocked session alone does not carry the vault away.
  A `.rowel` backup holds one lockbox: the open one, or another whose key the
  app holds (`appkey.rs`). The password asked for is the one that opens that
  lockbox: for the open lockbox, proved under its own backoff
  (`prove_session_password`); for one that is not open, proved under the
  primary's backoff (`verify_master_password`). An org lockbox is never
  saved this way, because no password opens a pack under the server's
  descriptor. The time of the last backup is recorded against the lockbox
  that was packed, found by its key descriptor.
- **User verification is the unlocked session plus consent.** The unlocked
  vault is the identity half of WebAuthn's "user verified" bit. The intent
  half is asked for on every registration and sign-in through
  `passkey::UserConsent`. An `Authenticator` cannot be built without one, so
  a transport must bring its own confirm prompt. A refusal ends the ceremony
  as denied. The desktop transport is the browser extension host
  (`browser::passkeys`), which asks through the app's dialog, one ceremony at
  a time.
- **Signature counters stay at zero.** Credentials sync across devices, so a
  per-device counter would look like a cloned authenticator to a relying
  party. New credentials use the constant zero the spec recommends for synced
  keys. An imported credential that arrived with a non-zero counter keeps
  counting.
- **The AAGUID identifies the model, not the device.** Every install uses
  one fixed value (`passkey::AAGUID`), so it cannot correlate a user across
  relying parties.

### Attachments

Any item except an env file can carry files (`commands/attachments.rs`). A
file is not stored inside the item, because an item is sealed and revealed
whole and its bytes would reach the webview on every reveal.

- **Storage.** One row per file in an `attachments` table in the same
  SQLCipher database. `entry_id`, `name`, `mime`, `size` and the timestamps
  are plain columns, protected at rest like an item's title. The `blob` is
  the file sealed with the app AEAD.
- **Keying.** AES-256-GCM under the `attachment-aead-key` subkey, a fresh
  nonce per file, and the attachment id as associated data, so a blob moved
  under another row fails its tag (`crypto::AttachmentCipher`). A
  master-password change reseals every blob under the new subkey, with the
  payloads, before the `PRAGMA rekey`. A sidecar-less (legacy-keyed) vault is
  refused attachments.
- **The webview never sees the bytes.** It names a file, and Rust reads,
  seals and stores it. The path must carry a grant: the attachment picker, or
  an OS drop on the window. A save unseals in Rust and writes through the
  export writer (`save::save_export`: owner-only on desktop, staged in the
  sandbox for the iOS exporter). The webview receives name, type and size.
  Add and save re-check the session epoch after their off-thread step. Every
  command fails on a locked vault.
- **Caps.** 10 MiB per file (`MAX_ATTACHMENT_BYTES`), enforced on the read
  itself (`read_regular_file_capped`). 128 MiB for all of a lockbox's files
  together (`MAX_VAULT_ATTACHMENT_BYTES`), archived ones included, refused
  before the file is sealed. That is half the 256 MiB pack cap, which also
  has to hold the items, indexes and WAL. The sync engine refuses to upload a
  pack larger than the download cap, so no device is handed a pack it cannot
  pull.
- **Delete and purge.** A file's state follows its item's. Deleting an item
  archives its files at the same instant, and restoring it brings back every
  file that still holds its bytes. An item a merge brings back live gets its
  files back the same way. Removing a single file, "delete forever"
  and a purge arriving through sync empty the file's blob, name and type in
  place, leaving a content-free row zeroed by `secure_delete`. Listing and
  saving a file require its item to be live.
- **Sync.** Rows travel in the pack and merge per row, last writer wins on
  `updated_at`. A purged row absorbs a live one, so a removed file does not
  come back from a peer that still holds it. Every write that touches both
  tables (delete, restore, purge, merge, the tombstone sweep) is one
  transaction and ends with `reconcile_attachments`, whose stamps come from
  the rows alone so every device writes the same thing. A file a peer added
  before it saw a purge, or one a crash left behind, is purged at the next
  merge. Tombstones are reclaimed with the items' after 90 days.
- **Export.** A `.rowel` backup is the database snapshot and carries
  attachments. Shares, the Bitwarden, CXF and CSV exports and the legacy
  `.swftx` export do not.
- **Duplicate.** Duplicating an item (`duplicate_entry` in
  `commands/vault.rs`) is done in Rust from the stored row, under the session
  lock, so the webview never supplies the copy's contents. The copy carries
  no passkey, so a credential never exists on two items in a lockbox, no
  password history, and none of the original's files. A copy into another
  lockbox (`commands/across.rs`) is a different act and carries the item
  whole.

### Password history

A login keeps up to ten passwords it has replaced (`passwordHistory`, newest
first) inside the sealed payload. Only the core writes it: every save that
can change a password (`save_entry`, the browser extension's `save_login`)
unseals the row it replaces and runs `Entry::record_password_change`, which
keeps the stored list and stamp and ignores what the caller sent. The
webview cannot plant a previous password or backdate a rotation.
`clear_password_history` rewrites the stored row in the core. A share strips
the history before sealing and again on receipt, and the audit does not read
it. It leaves the app only in an explicit export (a `.rowel` backup, or
Bitwarden JSON's `passwordHistory`, which is plaintext).

## Key lifecycle

### Unlock

The user types the master password in the webview. It is passed once to the
Rust core, which derives the key and opens SQLCipher on a blocking thread
(`spawn_blocking` in `commands/auth.rs`). The password is not stored.

A vault with a recovery kit has a second way in from the lock screen: the
code, which opens the primary's kit to the app key and must set a new master
password in the same step, ending the kit it used
([The recovery slot](#the-recovery-slot)). It is not a faster way to guess:
there is nothing to guess in 128 random bits, so it bypasses the unlock
backoff, and a successful recovery resets that backoff as an unlock does.

When the vault syncs, one copy outlives the unlock for a bounded time. A
second `Zeroizing` copy of the password is moved into a blocking-pool task
that tries it against the packs in the connected account that this device
lacks, and adds the ones it opens as lockboxes (`commands/autojoin.rs`). A
pack bound to another id than the one it is filed under is not added, and no
recovery code is sealed into a lockbox that is. The copy is used for those
Argon2id derivations, is never written anywhere, and is scrubbed when the
task ends.

- The task starts no new candidate after 60 seconds (`JOIN_BUDGET`).
- The copy therefore lives for at most that budget plus the one download in
  flight when it ran out. That download is bounded by the 256 MiB cap at the
  slowest rate that still counts as progress, not by a deadline, so a large
  pack on a slow link extends the copy's life by the length of that download.
- Packs not tried stay on offer in Settings › Lockboxes.
- Biometric unlock has no password and does not do this.

### In memory

The key is in the Rust session (`Session::key` in `session.rs`, a `VaultKey`
that zeroizes on drop), beside the open encrypted store handle. The key
does not cross to the webview. The session caches no unsealed item: each
operation unseals what it needs and drops it when done. What keeps other
processes out of that memory is in [Process hardening](#process-hardening).

**What is unsealed, and when.** While the vault is unlocked, item plaintext
is in the Rust process's memory during these operations, among others:

- **Unlock.** The open reads the metadata columns. It unseals only a row
  whose derived columns were never filled in, one written by an older build,
  and fills them (`backfill_derived_columns` in `session.rs`); a row that
  cannot be unsealed or written is tried again at the next unlock. Once per
  lockbox, the first unlock on a build with this check also unseals every
  login whose row shows no passkey, to set a passkey flag an older build could
  have left unset.
- **The audit.** The webview asks for it when the list first loads after an
  unlock and again when items change. It unseals every item outside the Trash
  one at a time, each scrubbed before the next is opened
  (`commands/audit.rs`). What it keeps of each until it is done is the id, a
  strength score, whether a website is plain `http://`, and an HMAC-SHA-256 of
  the password under a random key made for that one audit, by which reused
  passwords are found. With Breach monitoring on it also keeps the password's
  SHA-1, which the lookup is made by, until the lookups finish; that hash is
  not keyed, so a weak password could be guessed from it. The webview gets
  scores, flags, breach counts and reuse group numbers, by item id, and no
  password.
- **The list and search.** Neither unseals anything. The webview holds the
  metadata columns (`EntryMetaDto` in `models.rs`) and searches those.
- **Opening an item, or copying a value from it in the list.** `reveal_entry`
  (`commands/vault.rs`) unseals that one item and sends it to the webview
  with every field this build knows, except the passkeys' private keys. This
  happens when the item is opened: the eye on a field only unmasks a value
  the webview already has.
- **Saving an item** unseals the row it replaces.
- **Work over many items.** An export, an import's duplicate check, a
  master-password change, a browser fill, an agent's or the SSH agent's
  request and iOS's suggestions each unseal the items they cover, up to all
  of them. A master-password change, iOS's suggestions and a passkey lookup
  hold one item at a time; an export holds every item it writes until the
  file is built, and an import every item it read. A passkey lookup unseals
  every login, since no column holds the site a passkey is for
  (`passkey/store.rs`).

**What is scrubbed.** Scrubbed means overwritten with zeros before the memory
is freed.

- **The item.** `Entry`, and the websites, passkeys, custom fields, previous
  passwords and unknown keys in it, overwrite every string they hold when they
  are dropped (`ZeroizeOnDrop` in `models.rs`), on every path that unseals or
  receives one: the audit, a reveal, a save, a fill, a move, a share.
- **The item's JSON.** The buffers `PayloadCipher::seal` and `unseal` build are
  `Zeroizing`. The one an item is sealed from is allocated at its full length
  (`json_to_scrub` in `crypto/mod.rs`), so it leaves no outgrown copy behind.
- **What is taken out of an item to be sent.** A browser fill's logins, the
  sealed channel's messages in both directions and the JSON they are sealed
  from, the rows an export is written from and its JSON tree, and the text of
  a `.env` file read for the editor.

**What is not scrubbed.** These copies are freed as they are, or are not ours
to free, and a lock does not clear them:

- The buffer `serde_json` decodes a string with an escape in it (a quote, a
  backslash, a line break) through, and any string that was reallocated as it
  grew.
- What the webview was sent: the serialized reply and the request body of a
  save, which Tauri owns, and the JavaScript strings made from them, which are
  immutable and garbage-collected. The interface drops its references when the
  item is closed and on a lock; nothing can overwrite them.
- What a library computes with: the strength estimate's copies of a password,
  a passkey's key while it signs, the CSV writer's buffers, and the structures
  an import file is parsed into before it becomes items.
- The strings handed to Swift by the iOS AutoFill extension, and those held by
  the browser extension, `rowel` commands and other programs an item's value
  was given to.
- The OS clipboard. Clearing it replaces what it holds; it does not overwrite
  the copies the system or a clipboard manager made.
- Pages the operating system wrote to swap or a hibernation file. Items are
  not kept in locked memory.
- SQLCipher's page cache, which while the vault is unlocked holds the metadata
  columns in the clear. The item payloads in it are ciphertext.

Another lockbox's database is opened beside the session, with its key from
the ring (`aside.rs`), for a search across lockboxes and for moving or copying
items into it (`commands/across.rs`), and for a person's autofill: a browser
extension's fill, its code and an update of one of its logins
(`browser/beside.rs`), and on iOS the suggestions published to QuickType
(`credential_identities.rs`). A search, a move, an update and iOS's
suggestions open it under the run claim and close it before the claim is let
go. A fill only reads, so it does not take the claim: it counts itself as a
reader instead (`commands::sync::read_beside`). The open lockbox's own sync
run opens no other lockbox and goes on beside a reader; every other holder
of the claim, which may open that database or take its files (a move, a
nearby step, a password change, a delete), is turned away while a fill is
reading and keeps a fill out while it holds the claim. A search reads the plaintext metadata columns and
unseals nothing. A move or a copy unseals one item at a time with the open
lockbox's key and seals it with the other's. A fill unseals the logins whose
plaintext hosts may be the page's, as it does in the open lockbox, and hands
the extension only those its rules admit. The unsealed file bytes are
`Zeroizing`, and the unsealed `Entry` is scrubbed as set out above.

The person's extensions let in by the lockboxes beside the open one whose
pairings roam (see [Association](#association)), their identification keys
included, are read once per session and held in memory
(`AppState::roaming_beside`), so that an association can be checked on every
request without opening each lockbox each time. They are kept only for the
session and the set of lockboxes they were read from, not at all when one of
those lockboxes could not be read, and dropped as every session ends, a lock,
a password change or a lockbox switch included.

What can reach the disk while the vault is unlocked:

- **SQLCipher and SQLite.** SQLCipher overwrites its copies of the database
  key when it frees them. On desktop, with `cipher_memory_security` on
  (`store/sqlite.rs`), it does the same for every allocation SQLite makes,
  the page cache included, which holds decrypted pages and so the plaintext
  metadata columns: a lock closes the store, and what it freed is
  overwritten. SQLCipher also asks the system to lock that memory against
  swap, and that is not to be relied on. A lock is held on whole pages and
  is not counted, so freeing one allocation unlocks whatever else shares
  its page, a key included, and the system's limit on locked memory (about
  200 KiB by default on Windows, 8 MiB on current Linux kernels and 64 KiB
  on older ones) is soon passed. iOS and Android leave the setting off, and
  with it the overwriting of SQLite's own memory: its cost has not been
  measured on a device.
- **The resident keys, on desktop** (the session's vault key and every key in
  `appkey::Keyring`) live between uses in one region of memory the app
  reserves and locks when it starts, before any vault is opened
  (`keyslots.rs`, through the `memsafe` crate). The system does not write it
  to swap, it is left out of a core dump and zeroed in a forked child on
  Linux, and it is sealed between uses, so a stray read in the process faults
  (Windows can only make it read-only, so a read there still succeeds). The
  session and the keyring hold one copy of a workspace's key between them, in
  one slot, wiped when the last of them lets it go. The app first raises its
  own limit on locked memory where the system allows (the soft
  `RLIMIT_MEMLOCK` up to the hard one; the working set on Windows), so an
  unlock only writes into memory already locked and is never refused a
  lock. If the system refuses the region at start, the keys are held as
  before, on the heap, and the log says so once. So is a key too long for a
  slot, or one past the region's 64 slots.
- **The Rust copies made for one operation** (a `VaultKey` read out of the
  region, and the subkeys derived from it) are `Zeroizing` buffers, scrubbed
  when dropped but not locked, so the OS may write them to swap while they
  are in use. So may every key on iOS and Android, which reserve no region.
  A revealed secret on its way to the webview, and the webview's own memory,
  are not locked either.
- **A hibernation file** holds all of memory, locked pages included.

### Lock

On lock the key buffer is scrubbed (`zeroize`) and the store connection is
closed. A lock happens on:

- the Lock action;
- app exit (the session is dropped);
- the inactivity auto-lock (`autolock.rs`): 60 seconds by default,
  configurable up to one day;
- on desktop, the OS locking (`oslock/`).

**The auto-lock.** It is armed for the whole of an unlocked session and
re-armed by input in the webview (throttled to one ping every few seconds,
`touch_activity`) and by the window gaining or losing focus. The vault locks
that long after the last of those, whether the window is in front or behind.
When the window regains focus after the whole timeout has passed, the focus
event locks instead of re-arming. It measures by the wall clock, because the
timer's `Instant` does not advance across a sleeping Mac or a suspended iOS
process (`autolock::handle_event`).

**The OS lock.** On desktop the vault locks when the screen locks, on sleep
(and on wake, for a sleep noticed late) and on a switch to another user,
whatever the timeout: `com.apple.screenIsLocked` and the workspace
notifications on macOS, the session-change and power broadcasts on Windows,
logind on Linux. No setting turns this off. The timeout can be set to follow
the OS, in which case the idle lock runs to the one-day ceiling, so an OS set
never to lock or sleep still cannot keep the vault open indefinitely. That
setting applies only while the OS listener is running. Where it could not
start or was lost, the previously chosen timeout applies.

**The clipboard.** On desktop every lock, a lockbox switch included, clears
the clipboard if it still holds a secret the app copied, even with the
clipboard timeout set to "Never" (`clear_on_lock` in
`commands/clipboard.rs`).

- **macOS and Windows:** the copy carries the platform's concealed marker.
- **Linux:** the copy carries no concealed marker (the write falls back to a
  plain one), so a clipboard manager may record the value.
- **iOS: a lock does not clear the pasteboard.** `clear_on_lock` does nothing
  there, because reading the pasteboard back to compare would raise the
  system paste banner. The only clear is the expiry each write carries: what
  the user chose, or 24 hours when they chose "Never"
  (`IOS_MAX_PASTEBOARD_TTL`). A secret copied on iOS can therefore outlive
  the session it was copied in by up to 24 hours.

**A sync run in flight outlives a lock.** `SessionVault::capture` copies the
SQLCipher key into the run's vault handle (`sync/engine.rs`), and the run's
`PackRemote` owns a `Cryptor` derived from the same master key. Both are on
the blocking thread the run occupies. A lock ends the session but not that
thread, so those copies live until the thread ends.

- The sync client has a 15-second connect deadline and a 60-second read-stall
  deadline (`sync/mod.rs`). There is no whole-request deadline.
- A download that keeps arriving resets the stall deadline with every chunk,
  so the 256 MiB cap bounds it only at one chunk per stall window.
- The read deadline watches the response, not a request body being sent, so
  a server that drains an upload slowly holds the run for as long as it
  takes.

A slow, steady transfer in either direction keeps those key copies alive for
its duration. Closing this needs a whole-run deadline or a lock that aborts
the run. Neither exists.

### Biometric unlock

Opt-in. The app key (see the next section) is stored in the OS keychain
behind a biometric gate (`secure_store.rs`).

- **macOS and iOS (`GateMode::Protected`).** A data-protection Keychain item
  with a `SecAccessControl` of `kSecAccessControlBiometryCurrentSet` and a
  protection class of `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. The
  item is not included in a backup restored to another device, and it is
  deleted when the user removes their passcode. The OS enforces the biometric
  check on read, and the item is invalidated if the enrolled biometrics
  change.
- **macOS fallback (`GateMode::Prompt`).** The data-protection keychain needs
  the profile-gated `keychain-access-groups` entitlement. A build without it
  is refused with `errSecMissingEntitlement`. `secure_store.rs` then stores
  the key as an ordinary keychain item with no access control, under an
  account of its own, and runs the app's own `LAContext` policy evaluation
  before the read. This is weaker: the biometric check is enforced in the
  process, not by the keychain. The mode is recorded at enrollment and never
  re-derived, and the Settings row names which one is in force. Release
  builds are checked: `scripts/check-macos-entitlements.mjs`, run from
  `.github/workflows/release.yml`, fails the build when the bundle requests a
  profile-gated entitlement that no embedded provisioning profile grants.
- **Windows.** An AES-256-GCM blob in Credential Manager, sealed under a key
  derived from a Windows Hello key-credential signature. Opening it requires
  passing the Hello prompt, not merely being the logged-in user.
- **Linux.** Unsupported. The app reports biometrics unavailable and stores
  no ungated key.

**The master password is asked for again.** With biometric unlock on, the
master password can go untyped until it is forgotten. The device records when
it was last typed and proved, in a file of its own on the data root
(`storage::PASSWORD_PROVED_FILE`, epoch milliseconds), and only where what was
proved is the primary's password, which is the master password by definition:
a password unlock of the primary, a proof against the primary in an unlocked
app (`verify_master_password`, `require_vault_password`, and
`prove_session_password` while the primary is the open lockbox), a first-run
create or restore, and any re-key of the primary onto a password: a change
made here or the adoption of one made on another device, whichever lockbox
was open when it was asked for (`commands::auth::primary_rekeyed`, the one
place the primary takes a new key). A proof of another lockbox's own password is not
recorded: an org lockbox has a server's key, and a lockbox a change did not
reach is still on the old password. `commands::auth::unlock_biometric` refuses
with `PasswordReentryDue` once that record is the chosen interval old (7, 14
or 30 days, 14 by default; any other value a hand-edited `settings.json`
holds reads as 14), before the keychain item is read (`auth::password_due`).
The launch probe reports the same answer, so the lock screen starts on the
password with the reason rather than offering a biometric unlock that would be
refused; a probe older than the interval falls back on the refusal. With an
org lockbox in front, whose screen cannot take the master password, the reason
says to switch to the main lockbox. The unlock that takes the password records
a new proof.

- **It arms with the first proof.** With no record, biometric unlock is never
  refused. An install updated to this rule has none, so someone who has
  already forgotten the password is not locked out of a vault biometrics
  still open. A biometric unlock with no record says so in its answer
  (`confirmPassword`), and once that unlock is on screen the app invites the
  user to type the password once (`confirm_master_password`, proved against
  the primary under its backoff, whichever lockbox is open). It is offered at
  most once per launch, so a device that only unlocks by biometrics can go on
  unarmed for as long as its user declines.
- **Once armed, it is a lockout for whoever forgets the password.** A fresh
  install arms at setup, since creating or restoring the vault is a typed
  proof. From then on, someone who forgets the master password loses
  biometric unlock at the next interval, and with it the app (the iOS AutoFill
  extension aside, below). The ways back are the password, or a recovery kit
  once one exists. Nothing here resets the password.
- **The record is Rust's alone.** No command takes it or returns it, and the
  settings the webview patches do not hold it. The webview is told what
  follows from it: whether the password is due (the launch probe's
  `passwordDue`) and whether to invite a confirmation (the biometric unlock's
  `confirmPassword`). The interval is a setting and moves only among its three
  values. A record that is absent or does not read as a time is no record, so
  deleting the file disarms the rule and grants nothing else.
- **Wall-clock time**, as the auto-lock measures it, so the interval runs
  across sleep and restarts (`auth::reentry_due`). A record stamped more than
  five minutes later than the current time counts as due, so a clock thrown
  far back does not hold the interval open. Anywhere from five minutes before
  the stamp to the interval after it, though, the record is not due: someone
  who can set the device's clock can put the prompt off for as long as they
  hold it there. This is a memory aid, and does not stand against the device's
  own user. Setting the clock forward only brings the prompt sooner.
- **Not a gate on the vault.** Whoever passes the biometric check still
  reaches the vault through the iOS AutoFill extension, which has no password
  field and is exempt (see [The extension](#the-extension)).

**From the browser.** On macOS the browser extension's Unlock button can have
the lock screen run this same unlock with the window left behind the browser,
refused the same way when the password is due. Who can ask for it, and how
often, is in [Unlocking from the browser](#unlocking-from-the-browser).

### One master password for every lockbox

The primary lockbox's key is the *app key* (`appkey.rs`). Every other lockbox
keeps a copy of its own key sealed under it: AES-256-GCM under an HKDF subkey
of the app key, with the lockbox id as associated data, in a `0600` sidecar
beside its database (`vault.key.sealed`).

Opening the primary, by password or by the biometric item (which stores the
app key and nothing else), unwraps every sidecar into an in-memory ring. A
lockbox switch then opens the next database with no prompt and no Argon2id
run. The ring ends with every lock. The sidecars are useless without the app
key and stay on the device: the pack a lockbox syncs is under its own
password-derived key, so another device restores it with the master
password. A lockbox never opened with the password on a device has no
sidecar there. Its first switch shows its lock screen, and that unlock writes
one.

**Items across lockboxes** (`commands/across.rs`). The ring is also how the
open lockbox reaches the others while the app is unlocked:

- **Search.** The first search of a session lists the live rows of every
  other lockbox the ring holds a key for, org lockboxes included. The webview
  then holds their list metadata (kind, title, site host, username, tags,
  star, times) beside the open lockbox's, until a lock, a lockbox switch, a
  lockbox added or removed, or a change to another lockbox's items (a move
  or copy into it, a sync or nearby exchange that merged rows into it) drops
  it. A read that fails, as one does while a sync holds the lockboxes, leaves
  nothing held, and the search asks again. It never gets another lockbox's
  secrets or a reveal of its items:
  choosing such a row switches lockbox the ordinary way and opens it there. A
  lockbox the ring has no key for, or one that does not open with it, is left
  out.
- **Move and copy.** An item of the open lockbox is unsealed with its key and
  sealed with the other lockbox's, with its custom fields, password history,
  passkeys, tags, star and files, and written there in one transaction,
  under a new id whether it is moved or copied: an id it kept could meet an
  emptied row of the same id that another device has yet to send, which
  every merge holds final. Files that would take the other lockbox past its
  128 MiB attachment budget refuse that item. A moved item is then archived
  and emptied in the open lockbox in one write, as Delete forever leaves
  one: it is not in the Archive, and the emptied row is what reaches the
  lockbox's other devices and is final there. If that write fails, the item
  is still live in the open lockbox as well as in the other, and the user is
  told. A lock part way through a batch stops it; the other lockbox still
  syncs what had crossed. The other lockbox syncs at once on the key
  it was written with, still under the run claim.
- **Org lockboxes** are refused as the source or the target of a move or a
  copy: their items and key are their server's.
- **Autofill.** A person's fill, in the browser and on iOS, is answered from
  the open lockbox and from every other lockbox that fills beside it: one
  the ring holds a key for (on desktop) or whose key is sealed under the app
  key (on iOS), that is not an org lockbox, and whose switch **Fill from this
  lockbox when another is open** is on (`Workspace::fill_when_not_open` in
  `workspaces.json`, on by default, local to the device;
  `Workspace::fills_beside_open` is the rule). Turning the switch off takes
  the lockbox out of the browser extension's fills, codes, updates and
  associations and out of the iOS sheet and QuickType while another lockbox
  is open; it does nothing to the lockbox while it is the open one, and
  nothing to search, moves or agents. In the browser, a pairing made in a
  lockbox with agent access on fills from that lockbox alone
  (`Workspace::pairings_roam`). What each party reaches is in
  [What an extension can reach](#what-an-extension-can-reach),
  [Association](#association) and [The extension](#the-extension) (iOS).
- **Agent rules and grants stay with their lockbox.** Rules are kept in a
  lockbox and match its items by id, tag, kind or the whole lockbox. A moved
  item leaves the reach of the open lockbox's rules (one that named its id
  matches nothing until it is removed or runs out), and comes within the
  reach of the other lockbox's: one there that takes a tag, a kind or the
  whole lockbox covers it as it covers any item there, if that lockbox lets
  agents in. A copy is in the reach of both. A grant in flight for a moved
  item fails at its next use.

**The rule: one master password opens every lockbox.** The master password is
the one the primary opens with, and no lockbox is sealed under the app key on
the strength of any other (`commands/vault_password.rs`).

- **Create.** The typed password is proved against the app key before
  anything is made. In a vault with a recovery kit the lockbox is created
  under a bound key and given the kit.
- **Open or install with a typed password** (a lockbox's lock screen, a
  restore from a connected account). The lockbox first proves the password
  itself. The password is then derived under the primary's descriptor and
  compared with the app key in constant time (or, before the primary has been
  opened, tried against the primary's database), under the primary's
  failed-attempt backoff. A restore can bring in a pack sealed under any
  password, so the comparison must not be a free oracle on the master
  password.
- **A lockbox under another password stays closed.** A restore keeps it
  installed and recorded but unsealed, and answers `VaultPasswordRequired`.
  The user is asked for the master password, and
  `workspace_adopt_vault_password` proves both passwords (each under its own
  backoff), rekeys the lockbox under the master password with a fresh salt
  and its next generation, reseals its sync-account file, and only then seals
  its key under the app key. In a vault with a recovery kit the new key is
  bound, and the lockbox is given the kit.
- **Auto-join** only tries a password that has just been proved to be the
  master password, so what it adds needs no prompt. That the password opens a
  pack says nothing about the pack being current: an old copy opens with an
  unchanged password too, so nothing of the vault's is sealed into what it
  adds.

**Ordering.** Every step that settles which key is the app key and then reads
or writes sidecars by it (a proof filling the ring, a password change
replacing the key, a delete promoting a lockbox, a move onto the master
password) runs whole under one lock (`AppState::sidecars`). A slower proof of
a retired key cannot reseal a sidecar under it, or remove a fresh one as
stale, after a change has landed.

**A password change keeps the rule** (`change_master_password`). After the
open lockbox is rekeyed, every other lockbox is rekeyed too, each under a
fresh salt of its own, through the same snapshot-guarded procedure on its own
files, with its sync-account file resealed under its new key. No lockbox
stays restorable on another device only under the replaced password. A
lockbox the password does not open is logged as an error and left untouched.
One whose rekey fails stays on the password it had. Both are reported so the
UI can say the new password does not open everything on the device. The
change ends the recovery kit of every lockbox it rekeys, as every rekey ends
a slot, and when the vault had a kit a new one is offered at once
([The recovery slot](#the-recovery-slot)).

### A master-password change on a synced lockbox

Design: [password-change-sync-design.md](./password-change-sync-design.md).

**Key epochs.** Every rekey moves the lockbox to a new *key epoch*: a
descriptor with a generation one past the old (`KdfParams::gen`) and a fresh
salt. (Binding a key when a kit is made is the one rekey that keeps the salt,
and it starts the count again at 1; its nonce makes the key new all the same.)
Making, replacing and removing a recovery kit are rekeys, and reach the other
devices as a password change does. The epoch left behind, its descriptor
verbatim and its key, is kept beside the database in `vault.retired.sealed`:
newest first, at most three, sealed with AES-256-GCM under a subkey of the
current key (`VaultKey::retired_keys_key`) with the lockbox id as associated
data. Only a holder of the current key can read it, and it is never uploaded.
It is written inside the rekey procedure and rolled back with the sidecar. A
list that does not open reads as empty, which costs only the merge of an
old-epoch pack. (Deleting the primary promotes another lockbox and changes its
id, so its list stops opening, with the same effect.)

**The changing device.** It syncs once before the change and starts a run
after it. That run opens the account's pack with the retired key, merges it
and pushes it under the new epoch even when nothing else differs. Every other
lockbox the change rekeyed is synced the same way straight after its rekey,
without being opened as the session (`sync::run_workspace`). The account then
holds every lockbox under the new password, and the other devices answer one
prompt for all of them. These runs are best effort. One that fails leaves
that lockbox's account copy to its next run, which the retired key covers.

**A pack under a retired epoch.** It is merged and resealed, never installed,
so it cannot move a device back onto the replaced password. It is merged only
until the device has seen the account on its current epoch. That fact is
device-local bookkeeping in the lockbox's `meta` table (`sync_remote_kdf`):
the descriptor of the last pack the device pushed, or pulled and opened under
its current key. A restore scrubs it, it is never read from a pack, and it
stops matching when a change replaces the descriptor.

- **Before the device has seen the new epoch**, a retired-epoch pack is a
  slower device's push that landed before the change reached the account. It
  is merged.
- **After**, it can only be an old revision put back, a pack sealed under the
  replaced key by someone who still knows its password or holds an ended
  recovery code for it, a replace confirmed on a device that never adopted the
  change, or a push from such a device that crossed the change on Google
  Drive, where an upload is not conditional. It is refused as
  `VaultUnderRetiredPassword`: nothing merged, nothing pushed, and the replace
  described below is offered.

Without that refusal, anyone holding one of the three replaced passwords, or a
recovery code that opened one of the three replaced keys, and write access to
the account's folder could seal a pack that every device merges, including a
purge that erases items permanently.

**A pack whose header is neither current nor retired** is classified by one
rule, `KdfParams::succession`. A successor is "changed on another device"
(`PasswordChangedRemotely`). An earlier key is "under a password this device
has already replaced" (`VaultUnderRetiredPassword`), and is never moved to. A
foreign one is another vault. None of these runs pushes. Headers are matched
as parsed descriptors, not as text (`crypto::same_descriptor`), so one
respaced or reordered is still the current or retired key it names.

- **A bound lockbox** follows only a descriptor bound to the same lockbox that
  comes strictly after its own. The keys of one lockbox stand in one order, by
  generation, then nonce, then salt, and it is the same on every device; any
  key that is not later is earlier. Two devices that rekey at once so settle
  on one of the two keys, and the other stays behind for good. Were each to
  follow the other, whoever holds the code of the key that lost could bring
  both devices back to it. Another lockbox's id is foreign. Every unbound
  descriptor is earlier, whatever generation it claims: the header is writable
  by anyone who can write the account, and an unbound descriptor derives the
  same key under any generation.
- **An unbound lockbox** follows every descriptor bound to the vault id it is
  filed under, whatever the generations say, and takes one bound to any other
  id as foreign. A lockbox goes from unbound to bound and never back, so a
  device whose unbound generation has run ahead still follows the kit. Two
  unbound descriptors are ordered by generation, and two at generation 0 are
  different installs' vaults. That generation is a label anyone who can write
  the account can edit. It is enough there, because no recovery code hands out
  an unbound key: a pack the typed password opens was sealed by someone who
  knew that password.

**A password changed on a device that is behind** does not win over a bound
key. On a device that has not followed a first kit, the change makes another
unbound key, which no bound device follows. The device itself is asked for the
password the bound key is under, which is the one from before its change, and
is then on that password again, with its edits kept. Between two bound keys
made apart the order decides, and the losing change is undone the same way. A
change made because the old password leaked has to be made again once the
device has followed.

**A "delete everywhere" marker** opens under the current marker key or any
retired epoch's, with no such bound. A forged one stops sync and nothing
more, which any write access to the folder can already do.

**Adopting the new password** (`sync_adopt_password`). The account's header is
attacker-writable. The password is not tried against a header that is not a
successor under the rule above, so a password that has not changed cannot take
a device back to an old key. Under one that is, the typed password is derived,
which the KDF ceilings bound to a 1 GiB derive at worst, and is proved only by
opening the pack's snapshot with the result. That shows the pack was sealed by
someone who knew the password or, for a bound key, held the master of that
lockbox at that generation. A wrong password leaks nothing and counts against
the unlock backoff, which is consulted first. The adopted header becomes the
sidecar byte for byte, through the procedure a local change runs. Lockboxes
beside it that the ring holds and that share the password follow. The rest are
reported. The procedure ends the device's recovery slot, which was the
replaced key's, and the run that follows the adopt takes the one in the
account's header if it verifies under the adopted key (see
[The recovery slot](#the-recovery-slot)).

**Replacing the account's copy** (`sync_replace_remote`). Allowed only while
the last run failed with one of the two errors above, behind a confirmation
that names the loss: whatever only the account's copy held is gone. The
upload is conditional on the head revision it read. A device that joined
after an epoch cannot verify a pack from before it, and this replace is the
one place a user can lose edits through this flow.

Old revisions the provider keeps stay sealed under the password they were
written with.

### The recovery slot

A lockbox can hold a *recovery slot* beside its KDF descriptor
(`crypto/recovery.rs` in the core, `recovery.rs` in the app): what lets a
random recovery code open the lockbox in place of a lost master password. A
*recovery kit* is such a code made for the whole vault and written down by
the user (`commands/recovery.rs`): every lockbox the key ring holds gets a
slot opened by the same code.

A slot gives whoever holds the lockbox's master the code, and whoever holds
the code the master. The second half makes an ended code dangerous: it still
yields the master of an old copy, which opens like any key the password
derived, with the password never known. If a device took "the vault password
opens it" as proof that a pack is current, that old copy, put back into the
account, could draw the device onto a key the holder of the old sheet has, or
draw the vault's current code into a slot that person can read. Three rules
keep an ended code ended:

1. **A slot is only ever sealed over a bound master, and only honoured beside
   one** ([Key derivation](#key-derivation)). What a code hands out is one key
   of one lockbox. It cannot be relabelled as a later generation or as another
   lockbox, since the edited header names a key its holder does not have, and
   a bound lockbox takes every unbound header as earlier. Its nonce means that
   no device arrives at it again. An adopt derives only for a successor.
2. **A lockbox is the id its key is bound to.** A restore from an account, a
   join and an auto-join refuse a bound pack filed under any other id, and a
   backup file restores under the id in its descriptor. An old copy of a
   lockbox cannot come in as a new one.
3. **Only making a kit, and creating a lockbox or moving one onto the vault
   password, seal a code, and only over a key minted on this device.**
   Joining, auto-joining, restoring and unlocking never do. A key that arrived
   from outside bound may be one an ended code opens, and sealing the current
   code under it would hand that code over. One that arrived unbound is not:
   no code has opened an unbound key, and binding it makes a key no code has
   opened either.

- **What it is.** Two blobs. The lockbox's master key, sealed with
  AES-256-GCM under a key the code derives (HKDF-SHA256 under the slot's own
  random salt; the code is 128 random bits, so there is no guessing for
  Argon2id to slow down). And the code with the time the slot was made,
  sealed under a subkey of the master (`VaultKey::recovery_key`). Each blob
  has associated data of its own. The code is shown as 30 Crockford base32
  characters, the last four a checksum of the rest, so a typo is caught
  before anything is tried with it.
- **Where it is.** In `vault.recovery.json` beside the database, owner-only,
  and in the header of every pack of the lockbox (`sync/pack.rs`, format 2). A
  pack under a bound descriptor is format 2 with or without a slot. A lockbox
  that never had a kit packs as format 1, byte for byte as before. A header is
  plaintext, and anyone who can write the account can write one.
- **What makes one authentic.** A slot verifies under a key when its
  code-and-time blob opens under that key's recovery subkey and the master
  blob opens under the code inside to that key's master exactly. Only a
  holder of the master writes one that verifies: a forged slot, one copied
  from another lockbox, and one sealed under a replaced password all fail.
  Nothing that fails is kept, and neither is a slot beside an unbound
  descriptor.
- **A slot from before keys were bound.** No released build wrote a slot
  beside an unbound descriptor; development builds did. Such a slot is
  honoured by one thing only: a recovery on the device that holds it, so its
  owner is not locked out. The recovery puts the vault on a new password,
  which ends the slot. It is not synced, taken from a pack, sealed over or
  shown as the vault's kit; a kit begun beside one rekeys the vault first, and
  the rekey removes the file. A lockbox that arrives with one while a code is
  on screen is left out of that kit. Its code opened the unbound master
  itself, though, and that master derives the bound key of any lockbox,
  generation and nonce under the same salt, for as long as the password stays
  what it was. A vault that made a kit on such a build needs its master
  password changed once.
- **Which one is kept.** Of the slot a device holds and the one in a pack that
  opened under its current key, the later of those that verify, by the time
  sealed inside. A tie settles the same way on every device. A missing slot
  removes nothing. A device whose slot is ahead of the account's pushes, even
  when nothing else differs.
- **It ends with the key it was sealed under.** Every rekey deletes the slot,
  inside the procedure that snapshots and rolls back the sidecar: a password
  change, a kit replaced or removed, a move onto the vault password, and the
  adopt of a change made on another device. It is never sealed again under the
  new master. Whoever held the old master could read the code out of the slot,
  and whoever knew the old password and could write the account could have put
  a slot of their own in the header, which every device would have taken as
  authentic. Carried onto the new master, either would open the lockbox after
  the very change meant to lock that person out. So there is no record of a
  removal either: removing a slot is a rekey. A pack under a retired epoch is
  merged, never installed, and its slot is not looked at.
- **Restore** (from an account, a backup file, auto-join): the header's slot
  is kept once the password has opened the pack and the slot verifies under
  the key it derived. A lockbox that arrives without one is not given one.
- **Making a kit** (Settings › Security, or offered at setup, after a password
  change and after a recovery), for a vault that has none: a vault with a kit
  replaces it, since a second code beside the first would end neither. The
  master password is proved under the unlock backoff; where it was typed
  moments before (the session setup made, a change, a replace, a recovery) the
  session may begin one kit without it. With a typed password the open lockbox
  is synced first, and no kit is begun while the account is on a key the
  device has yet to follow: it would be a second key beside the account's, for
  one of the two to lose. The code is generated in Rust and held
  there, zeroized, until the user types one of its six groups back; only then
  is the code sealed into anything. A flow left half way, a lock and a lockbox
  switch all drop the code. On that confirmation every lockbox the ring holds
  that is still on an unbound key is bound, which needs no password, and the
  kit is sealed over the new keys, the primary first (when the primary's
  cannot be bound or written, none is). That takes in a lockbox that joined
  unbound while the code was on screen. Each is then synced, and the user's
  other devices ask for the unchanged password once.
- **Making one when a lockbox is already bound** (a kit was removed before,
  say, or a bound lockbox was joined from the account) rekeys first, exactly
  as a replace does, before the code is made. A key that is bound already is
  sealed over only if this flow minted it, in that rekey or in the password
  change, replace or recovery the kit follows (`recovery::Minted`). A lockbox
  that arrives bound while the code is on screen is left out.
- **A lockbox created later**, or moved onto the vault password, in a vault
  with a kit gets a bound key minted on the device and the primary's code with
  it. That is the code this device holds, which on a device that has not
  followed a replace or a removal is the ended one
  ([What an ended code can still do](#what-an-ended-code-can-still-do)).
- **Gaps.** A lockbox that reaches a device any other way after the kit was
  made (joined, auto-joined or restored without a slot of its own) stays
  without one until the kit is next replaced. The code does not open it. On a
  device whose ring holds it, a recovery still carries it over; anywhere else
  it needs the password.
- **Replacing or removing a kit** is a rekey of every lockbox on the device
  under the same password: a fresh salt and nonce and the next generation for
  each, still bound to the same lockbox, so the kit ends as every slot does,
  and the user's other devices ask for the password once. The new master
  cannot be derived from the old one, and the old one cannot be presented as
  its successor. A removed kit leaves its lockboxes bound. A lockbox the
  device does not hold is not rekeyed, and keeps the slot it has. A replace
  then makes a new kit. A password change and a recovery end the kit the same
  way, and a new one is offered after either.
- **Recovery** (the lock screen's "Forgot password?"). The code, checked
  for a typo first, opens the primary's slot to the app key; the open of the
  database is the proof. The vault then opens as a biometric unlock opens
  it, every lockbox is rekeyed under a new master password typed in the
  same step (12 characters at least, enforced in Rust), and a lockbox the
  ring does not hold is opened with its own slot. One the code does not open
  is left as it was and reported. A wrong code is an AEAD failure on a
  128-bit key and costs no backoff. A first-run restore from an account or
  a backup file takes the code too, against the slot in the pack's header,
  and sets a new password the same way.
- **Nearby sync.** A pack another device hands over carries the slot as the
  account's does, and the state two devices compare includes it. The empty
  pack a device on a retired key is given carries none.
- **Org lockboxes** never have one: their key is the server's. A vault whose
  primary is on the legacy key scheme is not offered one.

What a slot means for the rest of this document:

- **The code is as strong as the master password.** Whoever holds it and a
  copy of the lockbox sealed under the same master opens that lockbox, with
  no guessing involved.
- **A code is ended by a new master, and by nothing else.** Writing a
  different slot over one does not end the first: its code and any older copy
  of it (a revision the provider kept, a backup file) still open the master
  the lockbox is on. A rekey does, for everything written from then on by the
  devices that have followed it.
- **Two devices that each make a kit before syncing end up with one.** Each
  kit is on a key of its own, and at the same generation the order of the keys
  picks one, not the time either was made. The other device is asked for the
  password once, follows, and takes the slot in the account. The code written
  down for its own kit is ended, though the user has only just saved it, and
  opens nothing but copies already made with its slot. When the pack of the
  key that lost reaches the account first, the device on the key that leads
  stops there: it cannot open that pack, is never moved to it, and pushes
  nothing over it. It reports the account as under a password it has already
  replaced, which is the nearest thing it can say, and waits for the user to
  replace the account's copy from it; the other device, which saw only its own
  pack until then, follows after that with its edits kept. A first kit is not
  begun on a device that knows the account is ahead, so it takes two devices
  that have not seen each other's key. A replace and a removal are not held
  back by what the account says, since whoever can write there could then
  keep a code from being ended.
- **Old copies keep old slots.** A revision the provider kept and a backup
  file hold the slot they were written with, and its code opens that copy, as
  the password of the time does.
- **A slot can end without the device that made it being asked.** One made on
  a device and not yet synced is ended by a password change on another, and
  the code written down for it opens nothing once the first device adopts the
  change.
- **Someone who knows the current password and can write the account can add a
  slot of their own** to a lockbox under a bound key. It verifies, so every
  device takes it, and it opens the lockbox for as long as the lockbox stays
  on that master. They could read the lockbox with the password already; what
  the slot adds ends with the next rekey.
- **Before unlock the app reads only whether there is a slot.** The kit's
  status and the lock screen's "Forgot password?" offer are read off the
  primary's sidecar; nothing in it is opened until a code is typed.
- **The webview sees the code while it is shown.** The code reaches the UI to
  be displayed, copied (through the clipboard path that clears itself) and
  saved as a text file (owner-only, desktop). It leaves Rust once per kit
  and is not kept by the UI after the dialog closes.
- **Time is the writing device's clock.** A device whose clock runs ahead wins
  a race between two slots made close together.
- **A build that cannot read a header refuses the pack.** A pack under a bound
  descriptor is format 2, which builds from before recovery slots refuse as
  written by a newer version, for cloud sync, nearby sync and restores alike,
  rather than derive the unbound key and report a wrong password. A vault that
  makes a kit therefore needs every one of its devices updated, and still does
  once the kit is removed. A format 1 pack with a bound descriptor is refused
  as damaged: no build writes one. Extensions this build cannot read in full
  are refused the same way: a device writes the account back from what it
  holds, so reading around them would drop them.

### What an ended code can still do

This is about someone who holds a code that a replace, a removal or a password
change has ended, and who can also write to the cloud account or the shared
folder, where revision history supplies the old packs. The code tells them
neither the password nor the current key. Against a device that has followed
the change, for a lockbox the change rekeyed:

- **An old pack filed as a new lockbox** is bound to another id, and is
  refused.
- **An old pack relabelled with a later generation** is refused. Bound, the
  edited header names a key they do not hold: the device asks for the
  password, and the pack does not open with it. At the device's own generation
  it is one of two keys the order has already settled, so it is refused
  outright or asked about and not opened. Unbound, it is earlier than any
  bound key, and nothing is derived for it.
- **An old pack put back as it was**, or with its header respaced, is under an
  earlier key, and is refused once the device has seen the account on the
  current one. That holds for the key that lost when two devices rekeyed at
  once, and for a generation run up in the account before there was a kit.
- **The copy from before the first kit** is under a key no code opens. A
  device that is still on it, or is set up from it, and makes a kit there
  binds it to a key of its own, which the ended code does not open. Such a
  device has still not followed, and what is said of one below holds for it.
- **A pack whose slot was stripped** draws no code out of a device: nothing
  that arrives bound is sealed over without a rekey.

What is left:

- **Old copies.** The code still opens every pack that carried its slot, with
  the data as of then.
- **A device that does not hold the lockbox yet** (a new install, or a
  lockbox not joined there) has nothing to compare a pack with. It can be
  served an old copy under the right id, and the unchanged password opens it.
  The holder of that copy's code can then read what the device writes to the
  lockbox until it follows the current key. A copy on an unbound key names no
  lockbox, so it can be the copy of another lockbox under the same password,
  filed under this one's id: the device then holds that lockbox's items as
  this one, and can be led from there onto an ended key of this one.
- **A lockbox created on a device that has not followed**, or moved onto the
  vault password there, is given the code that device still holds, which is
  the ended one. A device set up from an old copy is the same case. Following
  later does not mend it: the lockbox is on a key of its own that nothing has
  succeeded, so it is not rekeyed, and other devices that join it keep its
  slot. The ended code goes on opening it, with read access to the account
  alone, until the kit is next replaced, or the password changed, from a
  device that holds it.
- **A lockbox the replacing device does not hold.** A replace, a removal and a
  password change rekey the lockboxes on the device doing it. One that is only
  on another device, or only in the account, keeps its key and its slot, and
  the ended code opens it in the same way and for as long.
- **A device that has not followed yet** is on the ended key until it does.
  It can be led to a key later than its own and older than the current, if
  the code opens that one: the prompt is the usual one and the unchanged
  password is right. A kit of its own does not change that. A device set up
  from an old copy counts its bound keys from 1 again, so every ended key of a
  later generation is later than its own, and following one ends the kit it
  made; the code of that kit is not sealed over the key it is led to. The
  current pack, once it is back in the account, prompts it again.
- **The moments before a change reaches the account.** Until a device has
  seen the account on its new key, it merges a pack under one it has just
  retired
  ([A master-password change on a synced lockbox](#a-master-password-change-on-a-synced-lockbox)).

After replacing a kit because its sheet was lost, open the app on every device
and enter the password where it is asked for, before creating a lockbox on any
of them or moving one onto the vault password. If one was created before its
device followed, or the replacing device did not hold every lockbox, replace
the kit again from a device that has followed and holds them all, and follow
on the others.

## The running app

### Process hardening

The desktop app and the command line take these measures when they start
(`harden.rs`): the app before any vault is opened, the command line in every
command. Each is best effort. A measure the system refuses is written to the
log and the process starts anyway. None of them holds against a process
running as root or as an administrator, against the kernel, or against a
program that can replace Rowel's binary. iOS and Android take none of them:
there the system already keeps one app out of another's memory.

- **No core dumps** (macOS and Linux, every build). The soft core-file limit
  is zero, so a crash writes no core file. A program Rowel starts, such as
  the one `rowel run` runs, inherits the limit and may raise it again. On
  Linux a core handler the kernel pipes crashes to (`systemd-coredump`,
  apport) is still handed the crash; `systemd-coredump` honours the limit
  and keeps no core.
- **Linux, release builds: not dumpable** (`PR_SET_DUMPABLE`). The kernel
  hands a crash to no core handler at all. Another process running as the
  user cannot attach with `ptrace` or read `/proc/<pid>/mem`, whatever the
  system's ptrace policy. A program Rowel starts is dumpable again from its
  `exec`. The webview's processes (WebKitGTK) are programs of their own and
  are not covered, and neither is a `rowel` that was started under `ptrace`
  to begin with.
- **Windows, release builds, the command line only: a restricted process
  DACL**, the approach KeePassXC takes. A program running as the user may
  wait on the process, query it and end it. It may not open it to read or
  write its memory, start a thread in it or duplicate its handles, and an
  Owner Rights entry stops it granting itself those rights back. This does
  not hold against an administrator, whose debug privilege passes over any
  DACL, nor against the program that started `rowel`, which keeps the
  handle it was given with every right. The process's threads keep their
  own default permissions.
- **Windows, the app: no restriction.** Another program running as the user
  can open the app's process and read its memory. The app's window is drawn
  by WebView2, a browser process of its own that works with handles into
  the app, and whether it still can under the DACL above has not been
  established on a Windows machine. The DACL would also not hold there
  against a program that asks for the process behind one of the app's
  windows (`GetProcessHandleFromHwnd`), which Windows 10, and Windows 11
  before 24H2, opens without checking it, nor against a global window hook.
- **macOS: nothing of Rowel's own.** The signed release build runs under the
  hardened runtime without the `get-task-allow` entitlement, so macOS
  refuses a debugger, or any other program, the task port it would read the
  app's memory through. `PT_DENY_ATTACH` is not used: it refuses `ptrace`
  attach alone, which on macOS reads no memory. A build signed otherwise
  (`tauri dev`, a local `tauri build`) has none of this.

A debug build takes the core-file limit alone, so it can still be debugged.

### Screen capture

On macOS and Windows a release build asks the system to leave the main
window out of screen captures, unless "Allow screenshots" is on in Settings ›
Security (off by default, `window::content_protected`). A change applies at
once. A debug build never asks.

- **Windows** (`SetWindowDisplayAffinity` with `WDA_EXCLUDEFROMCAPTURE`).
  Screenshots, recordings and screen sharing made through the system's
  capture APIs leave the window out. Before Windows 10 version 2004 they
  show it black instead. Microsoft documents this as not a security
  feature: a program that reads the screen some other way, a photo of the
  screen or a capture device still gets the window.
- **macOS** (the window's sharing type set to none). Captures through the
  older window-list APIs leave the window out. On macOS 15.4 and later a
  capture through ScreenCaptureKit, which recording and screen-sharing apps
  use, can still include it, and a full-screen screenshot taken with macOS's
  own tool has been seen to show it. Apple says no public API prevents
  screen capture. Read it as keeping the window out of some captures, not
  all of them.
- **Linux and iOS** have no such call, and Settings shows no switch there.
  Android flags the window secure whatever the setting
  ([Android](#android)).

The system's own windows that Rowel opens (a file dialog, the Touch ID or
Windows Hello prompt) and the tray menu are not covered. Nothing here stops
a keylogger.

## Starting and importing

A new install starts with no vault. `app_status.initialized` is true only
when the encrypted database exists. A legacy `vault.swftx` file alone does
not count, and nothing is migrated automatically on unlock. Bringing existing
data in is an explicit action, by one of five paths.

**Restore a backup as a new vault** (`setup_restore_from_file`,
`commands/setup.rs`). A `.rowel` backup is the same pack the sync engine
uploads: the plaintext KDF descriptor, the lockbox's recovery slot if it has
one, and the SQLCipher snapshot (`sync/pack.rs`), written by `export_vault`.
Restoring installs it through the same `restore_from_pack` path as a restore
from an account. It is allowed on fresh installs only, the password is
validated by SQLCipher opening the snapshot, and the source device's sync
bookkeeping is scrubbed.

**Restore a backup as a new lockbox** (`workspace_restore_from_file`,
`commands/workspace.rs`). The same `.rowel`, restored beside the lockboxes an
unlocked app already has, with the master-password check under the primary's
backoff. A wrong password writes nothing. The lockbox arrives connected to no
account. A backup of a lockbox already on the device is refused:

- **By id.** Once the pack has opened, its vault id is compared with every
  lockbox on the device: the open one's, the ids the registry records, and
  for a lockbox with no recorded id (one that never synced) the id in its
  own database, opened with the key the app holds for it. A lockbox that
  cannot be read that way refuses the restore until it has been opened once,
  because it could be the backup's source.
- **By key descriptor.** A vault made before vaults carried ids is backed up
  with none. (A bound descriptor names its lockbox's id, so such a backup is
  never without one, and is restored under it.) The descriptor carries the
  vault's random salt and is in plaintext beside every lockbox, so a lockbox
  on the device under the same descriptor is the backup's source whatever id
  either has. An id-less backup is filed under an id derived from the
  descriptor, so it cannot be restored twice.
- **Limit.** The descriptor does not recognize a source whose password or
  recovery kit changed after the backup was taken. That source is known by its
  id alone.

**Import a legacy vault into the open lockbox** (`import_swftx`,
`commands/vault.rs`). A `.swftx` from the Electron-era app is independently
encrypted under its own master password. Each item is decrypted under the
backup's key, resealed under the session key and merged by id. The loop runs
off the UI thread and emits `import:progress` events.

**Restore a legacy vault as a new vault** (`setup_restore_from_legacy`,
`commands/setup.rs`). For an install with no vault. The `.swftx` is opened
under its own password first, and a wrong one writes nothing. A vault is then
created under that password and the items are resealed into it. A failure
after the open removes the new vault.

**Import another app's export into the open lockbox** (`import_entries`,
`import_qr_images`, `commands/import.rs`). The file is parsed in Rust, each row
is sealed under the session key, and the rows are written in one transaction.
Rows the lockbox already holds verbatim are not written again. Among them are
the authenticator apps' exports, which hold one-time-code seeds:

- **What is read.** Aegis's plain JSON export, 2FAS's `.2fas` backup, and the
  `otpauth-migration://` links of Google Authenticator's transfer QR codes,
  read off pictures the user picked (`pick_files`) or dropped. An encrypted
  Aegis vault or a 2FAS backup made with a password is refused
  (`encryptedExport`): nothing here takes another app's password. Counter-based
  (HOTP), Steam and other non-RFC 6238 codes are refused per row.
- **Pictures.** Decoded as in [QR codes](#qr-codes), and never written, cached
  or sent. Only the import report returns to the webview: counts and per-row
  messages, never a seed. The links read off the pictures and the decoded
  protobuf are `Zeroizing`.
- **Codes onto existing logins.** Under the session lock, the logins whose
  title or website host names one of the issuers are unsealed, as the
  duplicate check already does for rows sharing a title. An account goes onto
  the one login that matches its issuer and account and has no code yet; that
  login is resealed with the code and stamped as edited now, so the change
  syncs like any edit. A login that already has a code is never changed, and
  an account that fits none, or several, becomes a new login. The report
  counts the codes attached apart from the logins created.

## Cloud sync

Sync is optional and set per lockbox. A lockbox syncs through one account:
Google Drive, Dropbox, iCloud, a WebDAV server, or a folder on the computer.
An org lockbox syncs through its company's Rowel Server instead (see
[Org lockboxes](#org-lockboxes)). Every sync request, and every read and
write in a sync folder, is made by the Rust core, not the webview.

The two never mix. An account is only ever given to a lockbox it may carry:
a Rowel Server to a lockbox whose key that server holds, and an account of
the user's to every other. The one check sits where a lockbox's account is
written (`sync::account`), so a create, a restore and a connect all pass
through it, in both directions. A lockbox the user makes is given the
account their own lockboxes sync through, whichever lockbox is open, and
never an org lockbox's server. An org lockbox's server is neither
disconnected nor replaced: it leaves by being removed from the device.

### What the account holds

- **One pack per lockbox**, `<vault-id>.rowel`: the plaintext KDF descriptor
  (algorithm, costs, salt, generation, and for a bound key the same vault id
  the file is named by), the lockbox's recovery slot when it has one
  (ciphertext, see [The recovery slot](#the-recovery-slot)), then a SQLCipher
  snapshot of the lockbox.
- **Possibly a deletion marker**, `<vault-id>.deleted` (below).
- **On Google Drive, share files** (see
  [Sharing a secret](#sharing-a-secret)).

The master password and derived keys never leave the device, but for the
master key a recovery slot carries sealed under its code. The provider sees
file names, sizes and times. A pack written without the key fails
SQLCipher's page authentication. A pack's header carries its salt and costs,
so whoever obtains a pack can guess the master password offline at
Argon2id's cost per guess, as with a stolen database. A recovery slot in
the header gives nothing to guess against: its code is 128 random bits.

### Providers

| | Google Drive | Dropbox | iCloud | Folder | WebDAV |
| --- | --- | --- | --- | --- | --- |
| What the app can reach | Files it created (`drive.file` scope) | Its app folder, `Apps/Rowel/` | Its own CloudKit container, `iCloud.app.rowel`, private database | The folder the user picked; it reads and writes only under its `Rowel/` | Everything the user's sign-in can reach on the server; it reads and writes only under `Rowel/` in the folder the user named |
| Where packs are | `Rowel/Vaults/` | `Apps/Rowel/Vaults/` | Records of type `VaultEntry`; no folder the user can open | `<folder>/Rowel/Vaults/` | `<folder URL>/Rowel/Vaults/` |
| Sign-in | OAuth 2 with PKCE | OAuth 2 with PKCE; public client, no secret | None: the device's iCloud account | None: the folder picked in the OS dialog | HTTP Basic with the user name and password typed, on every request, over TLS |
| Stored credential | Access and refresh tokens | Access and refresh tokens | No token; the account's CloudKit user record name | No token; the folder's path | The folder's URL, the user name and the password |
| Overwriting a pack | By file id; the revision is not checked | Compare-and-swap on `rev` | Conditional on `recordChangeTag` (`ifServerRecordUnchanged`) | Written beside, then renamed over it if the file's SHA-256 is still the one the run pulled; a check and then a rename, not one step | `PUT` with `If-Match` on the strong ETag the run pulled; `If-Match: *` when the server gives a weak ETag or none |
| Two files of one name | Possible; the oldest is used | Not possible | Not possible | Not possible | Not possible |
| Available on | Every platform | Every platform | Apple devices, in builds signed with the iCloud entitlement | Desktop | Every platform |

Code: `sync/providers/gdrive/`, `sync/providers/dropbox/`,
`sync/providers/icloud/`, `sync/providers/folder.rs`,
`sync/providers/webdav/`, behind one trait (`sync/store.rs`).

**Google Drive's unconditional write.** The engine reads the pack's head
revision before uploading, but Drive's update does not check it. Two devices
pushing at the same moment can cross, and the later upload replaces the
earlier. The replaced device has lost nothing locally: its state still
differs from the account's, so its next run pulls, merges and pushes the
union (`sync/engine.rs`). Dropbox and iCloud fail the second write instead,
and that run retries.

**A folder is as private as the folder.** The core writes the same encrypted
pack there that a provider would hold, so whoever can read the folder (another
account on the computer, the admins of a network share, the tool or cloud
client that carries it, a backup of it) gets what a provider gets: a pack to
guess the master password against offline. Whoever can write there can do
what write access to a cloud account allows: delete the pack, put an old one
back ([Rollback](#rollback-through-a-providers-revision-history)) or plant a
deletion marker. On macOS and Linux the files are created readable by their
owner only; on Windows they take the folder's permissions.

- **Its revision is the content's.** Every look at the pack hashes the file
  afresh, so another device's write through the folder is seen whatever the
  file's times say.
- **Its overwrite is two steps.** The hash is checked once the new pack is
  staged beside the old one, and the rename follows. Two devices that write
  one shared folder (a network share, say) in the same instant can both pass
  the check, and the later rename replaces the earlier with no conflict copy.
  As with Drive's unconditional write, the replaced device has lost nothing
  locally: its next look finds a revision it did not leave, and that run
  pulls, merges and pushes the union. A lockbox's first pack is made with a
  hard link, which cannot replace a file; a file system without hard links
  (FAT, exFAT, some network shares) gets a look and then a rename, with the
  same window and the same recovery.
- **Links are not followed.** A peer that can write the folder can put a link
  where `Rowel/` or its packs folder belongs, and a file-sync tool carries one
  to the other devices. Followed, reads, writes and "Delete everywhere" would
  act on whatever directory it leads to. Each call asks what is there without
  following it and fails on anything but a real directory. The folder the user
  picked may itself be a link. The check and the file operation after it are
  separate calls, so a link swapped in between the two is still followed.
- **A missing folder is an error, never an empty account.** Picking a folder
  makes `Rowel/` in it, and every later call requires it. An unmounted share,
  an unplugged disk or an empty mount point is reported as a sync failure
  naming the folder, so no run reads it as a first sync and uploads again.
- **Conflict copies are left alone.** A file-sync tool that saw two writes at
  once keeps one under a name of its own (`*.sync-conflict-*`,
  `* (conflicted copy) *`). Only the exact pack and marker names are ever read
  or removed, so a copy stays in the folder, as an older pack, until the user
  deletes it. The device whose write became the copy still holds what it
  wrote, and its next run merges it back in.

**A WebDAV server holds the password.** Unlike an OAuth grant, the
credential a WebDAV server takes is the user's password itself (an app
password, where the server makes them, which the form suggests), and the
server receives it with every request. Whoever runs the server, or reads its
logs, has it, and whatever else that password opens. The packs it receives are
the same encrypted bytes any provider holds.

- **TLS only.** The address has to be `https://`; `http://` is accepted only
  for `localhost` and loopback addresses, where nothing leaves the machine.
  Certificates are checked against the OS trust store (Mozilla's roots on
  Android); a self-signed certificate is refused unless the OS trusts it.
- **No redirect is followed.** Every request carries the sign-in, so a
  server that answers with a redirect gets an error back, and the host it
  pointed to is never sent anything.
- **Writes and ETags.** `create` is a `PUT` with `If-None-Match: *`, so it
  never replaces a pack another device created. `update` carries the strong
  ETag the run pulled in `If-Match`, and a `412` fails the run as Dropbox's
  compare-and-swap does. A weak ETag (`W/"…"`) cannot match under `If-Match`,
  so it is used to see a change (the pre-flight, the checks between runs) and
  the write sends `If-Match: *`. A server that gives no ETag gets the same
  `If-Match: *`, with no revision at all: the write is then as unconditional
  as Drive's, except that it never creates a pack that is gone, and every
  check between runs becomes a whole run.
- **What it says is not trusted.** `PROPFIND` answers are parsed with a
  pull parser that refuses a document type (no entity is ever expanded),
  any entity but XML's five, more than 10,000 resources, 32 levels or 4 MiB.
  A listing has to name the folder it was asked about, or it is an error
  rather than an empty account, and so is one that answers anything but a
  `404` (a `403`, say) in place of the folder, of a pack or of the packs
  folder: a lockbox the server will not show is never read as one that is
  not there; an `href` on another host, outside the folder
  or more than one level down is left out; no request URL is ever built from
  an `href`, only from the folder the user named and a plain file name.
- **A missing `Rowel/` is an empty account**, as in Dropbox: the next push
  makes the folders and uploads again. The folder the user named being gone
  fails that push instead.
- **Not done:** Digest authentication, client certificates, trusting a
  certificate the OS does not, and following a redirect on the same host.

**Google's client secret.** The desktop build carries a Google "Desktop app"
OAuth client id and secret. A secret shipped in an installed app is not
confidential. PKCE is what protects the code exchange.

### Sign-in and stored credentials

- **Desktop.** The consent page opens in the system browser. A one-shot
  listener on `127.0.0.1` captures the authorization code, on an OS-chosen
  port for Google and one of the registered ports for Dropbox. It gives up
  after five minutes (`sync/account.rs`).
- **iOS.** The mobile client is public (no secret, PKCE) and redirects to a
  URL scheme the app registers.
- **State.** Every request carries a random `state` that the redirect must
  echo. On a phone, where any app can open a URL on the scheme, that check is
  what rejects a redirect the app did not ask for.
- **iCloud.** Connecting checks that the device has an iCloud account and
  records its CloudKit user record name. Every run compares the device's
  account with it and refuses to sync through a different one.
- **Folder.** Connecting opens the OS folder dialog from the Rust core, as
  `pick_file` does; the webview never names the path. The path is the
  account, and Settings shows it while the lockbox is unlocked.
- **WebDAV.** The webview's form sends the folder's URL, the user name and
  the password to the core once, with the connect command; the password is
  held zeroized from there (`Zeroizing<String>`). The core checks the address,
  signs in, checks that it is a folder, makes `Rowel/` and writes and deletes
  a small file there before anything is kept, and only then probes the account
  as any connect does. The password is never sent back to the webview,
  never put in a URL and never in an error or a log line: the errors name the
  host at most, and `Tokens`' `Debug` prints only that a password is there.
  Settings shows the user name and the URL while the lockbox is unlocked. The
  `Authorization` header is built in zeroized buffers and marked sensitive;
  the copy the HTTP stack keeps while a request is in flight is not zeroized.
- **Storage.** The tokens (or, for iCloud, the account id, for a folder, its
  path, and for WebDAV, the URL, user name and password) are in one file per
  lockbox, `auth/<provider>.swftx`, sealed under that lockbox's key and
  resealed on a master-password change. They are unreadable while the vault
  is locked.

### A run

A run pulls the account's pack, merges it into the local lockbox and pushes
the result (`sync/engine.rs`). It skips the pull when the pack's revision is
still the one the last run of this session left, since that pack was merged
then; on WebDAV, whose revision does not promise as much, it always pulls.

- **Every push is the whole state**, and the merge is idempotent,
  commutative and associative. Devices converge on the same state whatever
  order runs happen in. When two devices changed the same item, the newer
  edit wins, by the clocks of the devices that made them; a change made to a
  version a device already holds is always stamped newer than that version,
  whichever clock wrote it.
- **Deletions are tombstones**, reclaimed after 90 days.
- **Reads are not cached.** The pack is located again on every call, and
  listings follow pagination to the last page (`sync/store.rs`).
- **Downloads are capped** at 256 MiB, enforced as the bytes arrive. The
  engine refuses to upload a larger pack.
- **Deadlines** are 15 seconds to connect and 60 seconds of read silence.
  There is no whole-run deadline (see [Lock](#lock)).
- **Checks between runs.** While a lockbox is unlocked the webview asks the
  core every 15 minutes, and when the window comes back to the front (at
  most once a minute), whether the account moved (`sync_check`). The core
  reads the pack's revision and compares it with the one the last run here
  left; a run follows only when they differ, when the last run failed, or
  when a local write is waiting for one. A check takes the run claim and the
  same key copy a run takes (to read the token file), and nothing else; a
  locked lockbox answers it with nothing.

### The deletion marker

"Delete everywhere" writes a marker, `<vault-id>.deleted`, that stops every
device syncing that lockbox. The marker is authenticated: its body is sealed
with AES-256-GCM under a subkey of the lockbox's key
(`VaultKey::delete_marker_key`) with the vault id as associated data
(`sync/marker.rs`).

- A marker that does not open is logged and treated as absent. That covers
  an empty one, one planted by someone with write access to the folder, and
  one copied from another lockbox.
- No device deletes a pack because it found a marker. Only the device that
  ran "delete everywhere" removes the pack.
- One exception: a first upload re-checks for a marker after its write and,
  if a valid one landed meanwhile, removes the one file it just wrote, by the
  handle its upload returned.
- A forged or replayed marker can therefore stop sync and nothing more. The
  UI then offers to re-upload the device's copy, which clears the marker, or
  to delete it locally.

## Automatic backups

On the desktop, with Settings › Sync & backup › Back up automatically on,
the open lockbox is written as a `.rowel` backup into a folder at most once
a calendar day while it changes (`backup.rs`). Off by default.

- **A backup is a pack.** The same file a manual backup and a sync push
  write: the plaintext KDF descriptor, the recovery slot if the lockbox has
  one, and the SQLCipher snapshot. It opens
  with the master password the lockbox had when it was written, and whoever
  has the file can guess that password offline at Argon2id's cost per guess,
  as with any pack. After a password change, the backups already written
  stay under the old password, and open to a recovery code the lockbox had
  then.
- **As private as the folder.** Each file is written owner-only and by
  atomic rename (`storage::atomic_write_private`). The default folder is
  "Rowel Backups" in the user's Documents (their home directory on a system
  that names no Documents folder), which the OS may itself sync to a
  cloud (iCloud Drive's Desktop & Documents, OneDrive's folder backup); a
  portable copy uses its data folder, on the drive it travels with. The folder
  is chosen with the OS dialog opened from Rust and kept in `settings.json`
  in plaintext; the webview cannot set it.
- **What is kept.** The ten newest automatic backups of each lockbox. A
  file's name is the manual backup's, then a tag of eight random hex
  characters that is that lockbox's alone, then " automatic" before the
  extension. Older ones are deleted by that tag and mark; no other file in
  the folder is touched. Two lockboxes of one name are two sets of files, and
  a lockbox renamed since still rotates the backups made under its old name.
- **Bookkeeping beside the vault.** `vault.auto-backup.json` holds when the
  last one was written, the folder it went into (another folder is given a
  backup at the next check), the lockbox's tag, a SHA-256 digest over the
  lockbox's rows as it held them with a short one of its recovery slot (what
  tells a changed lockbox, or one given a recovery kit, from one that has
  not), and why the last try failed. Plaintext, like the last-backup date: a
  time, a path, a random tag, hashes over sealed data, and a reason. A missing or unwritable folder is reported on
  the Settings row only.
- **Under the session.** A backup is packed only while the vault is
  unlocked, from a connection keyed as the session is, and is not written if
  the vault's key changed while it was being made.

## Other network requests

Every HTTPS client in the app is built by `sync::http_client_builder` and
shares a connect deadline and a read-stall deadline. A connection that stops
answering fails the operation. Response bodies are capped as they arrive:
256 MiB for a pack, 2 MiB for a share, 1 MiB for a breach-check range, 512
KiB for a page read for its icon, 256 KiB for an icon.

**Favicons** (`favicon.rs`). Rowel uses no icon service: a lookup starts at
the host the item already points at. It does not end there. The site decides
where its icon is, so a lookup can contact other hosts.

- **Where requests go.** First `https://<host>/`. Then the icon URLs that
  page declares, in order until one yields an icon; they may be on another
  host, such as a CDN. If none does, `https://<host>/favicon.ico`. Each of
  these is followed through redirects for at most 5 hops in all
  (`MAX_REDIRECTS`), to any host that passes the rules below. Every host
  contacted sees a request from the device's address. Its User-Agent is
  `Mozilla/5.0 (compatible)`, which names neither Rowel nor a password
  manager. It is the same string on every install and the request is not a
  browser's, so a site that looks for it can still tell these requests apart.
- Only while the vault is unlocked, and only over HTTPS.
- Never to an IP literal or a local-only name (`.local`, `.lan`,
  `.internal`, `.home.arpa`, `.localhost`).
- The host comes from an item's URL, which may be imported data. Each hop
  (the page, every icon it names, every redirect) is resolved in the app,
  refused unless every address is public, and connected to those addresses.
- Raster image types only. A remote SVG is refused.
- A lock during a lookup ends it. Results, misses included, are cached in
  the lockbox.
- Only with "Download icons" on in Settings › Security, which it is by
  default. Off, no request is made: an icon already cached in the lockbox is
  still shown, a host without one shows a glyph, and no miss is recorded.
  Switching it off during a lookup ends the lookup, as a lock does. The
  setting is per device and is checked in the Rust core
  (`favicon::may_fetch`), before every request.

**Passport emblems** (`emblem.rs`). A passport item's cover shows the issuing
country's emblem, fetched from `rowel.app/assets/passport/emblems/`. The
request tells that host the issuing country. It is made only while unlocked
and with "Download icons" on, the switch the favicons are under, and once per
country per lockbox, then cached in the lockbox. The set's
`version.json` is read at most every 6 hours; it is the same for everyone.
Only an SVG of one fixed shape (a `viewBox` and even-odd paths) is accepted.

**Breach check** (`hibp.rs`). Off by default. With Breach monitoring on in
Settings › Health, each audit checks every distinct password it covers against
Have I Been Pwned's range API.

- The password is hashed with SHA-1 on the device. The first 5 hex
  characters of the hash are sent. The response lists every known suffix for
  that prefix, and the remaining 35 characters are matched locally.
- The request asks for padding (`Add-Padding: true`), so response size does
  not reveal which prefix was asked for.
- The service sees the device's IP address, the number of distinct
  passwords and one hash prefix for each.
- A failed request reads as "not checked", never as "not breached", and the
  audit still completes offline.
- The webview receives, per item, how many times the password has been seen
  in breaches, or nothing when the check was off or the lookup failed.

**Updates** (desktop). The updater requests
`https://github.com/fwdai/rowel/releases/latest/download/latest.json` two
seconds after launch and on a manual check (`src/api/autoUpdate.ts`). With
"Install updates automatically" on (Settings › General, the default) a found
update is downloaded straight away; off, the check stops at `latest.json` and
the download waits for the user to choose Install. iOS updates come through
the App Store.

**No telemetry.** The app has no analytics, crash reporting or usage
reporting.

## What Rowel defends against

- **A lost or stolen device.** The vault is SQLCipher-encrypted databases
  with a second AEAD layer over each item's secrets. Without the master
  password, or the biometric gate on that enrolled device, the contents are
  unreadable. The key is never stored in the clear, and the auto-lock limits
  how long an unlocked session stays open.
- **A compromised cloud account or sync channel.** It yields ciphertext. A
  pack written without the key fails authentication, and a forged deletion
  marker can only stop sync. Write access together with a master password
  the user has since replaced lets someone seal a pack under it. A device
  that has seen the account on its current password refuses that pack, so it
  is merged only between a change and that device's first push or pull under
  the new password, and by devices still on the old one (see
  [A master-password change on a synced lockbox](#a-master-password-change-on-a-synced-lockbox)).
- **A stalled or hostile network peer.** Deadlines and size caps bound every
  request (see [Other network requests](#other-network-requests)), so a
  stalled connection fails the run instead of holding the `syncing` flag,
  and with it manual sync and lockbox switching, until the process exits.
  The OAuth loopback listener gives up after five minutes.
- **A server breach, for lockboxes the user makes.** No server holds them or
  their keys, and there is no account. This does not cover an org lockbox: a
  breach of the company's Rowel Server, with its root key file, exposes
  every org lockbox that server holds (see
  [The Rowel Server](#the-rowel-server)).
- **The app-switcher snapshot.** While the unlocked vault is on screen but
  the window is not in front, an opaque cover is drawn over it
  (`src/components/elements/PrivacyScreen`). iOS snapshots the webview for
  the app switcher when the scene resigns active and keeps that image on
  disk until the app is foregrounded. The same image is what Mission Control
  shows and what a screenshot of an unfocused window captures.
  - The cover goes up on the focus event that precedes the snapshot, with no
    animation, since a fade would give the system a half-transparent frame.
  - It is mounted with the unlocked vault only, never over the lock screen.
  - It starts covered when the document is unfocused or hidden at mount,
    then reconciles against the window's own `isFocused()`.
  - If the window focus subscription fails, it falls back to DOM `focus`
    and `blur` events.
- **File-level backups.** Time Machine, disk images and cloud file backups
  carry only the encrypted database.
- **A tampered update.** Updater artifacts are minisign-signed and verified
  against the public key in `src-tauri/tauri.conf.json`. An unsigned or
  modified artifact is rejected. A verified update is downloaded and staged
  in the background, and the app shows a restart prompt. It is applied when
  the user restarts, or the next time they quit and reopen. The signature
  says the artifact came from the release pipeline, not that the pipeline was
  sound: a user who would rather wait out a new release turns "Install
  updates automatically" off, and is then only told that a version exists.

## Sharing a secret

Design: [share-design.md](./share-design.md). A share is one item,
sanitized, sealed under a fresh random 256-bit AES-GCM key and uploaded to
the sender's own Google Drive as an "anyone with the link" file. The link
carries the file id and the key. Sharing is available from a lockbox synced
to Google Drive.

- **What Google holds.** The ciphertext, the file's creation time, and file
  properties: the item's kind, the sender's opaque local item id, the
  lockbox's sync id and the expiry time. It never holds the key. Neither the
  lockbox key nor the master password is involved.
- **The link is the secret.** Anyone who obtains it can open the share while
  the file exists. Rowel cannot protect the channel the sender sends it
  over. Two things limit the exposure, and they differ in strength:
  - **Rowel refuses to open a share after 24 hours.** The expiry is inside
    the authenticated ciphertext, so every Rowel client enforces it whether
    or not the file is still on Drive.
  - **Deleting the file is best effort.** Revoke deletes it at once.
    Otherwise the sender's devices sweep expired shares after each
    successful sync and when the shares list is opened, which needs a device
    to be on. Until then the ciphertext is downloadable, and someone holding
    the link and using their own AES-GCM code can decrypt it past the 24
    hours. Deletion is the hard stop, and revoke is the only immediate one.
- **Integrity.** A modified or substituted file fails AES-GCM
  authentication.
- **Sender-controlled content is not trusted.** Encryption proves the sender
  held the key, not that the item is well-formed. On receipt the item is
  sanitized again (id, timestamps, favorite, passkeys and password history
  stripped), its kind is checked, and it is always saved as a new row, so a
  crafted share cannot overwrite an existing item. A custom item travels
  whole: its fields, its note and its template id. A template the
  receiving build does not know opens there as an item made from none.
- **Size.** Downloads are capped at 2 MiB and time-limited, because a pasted
  link can name any public Drive file. The same cap applies to the sealed
  item before upload, so a share nobody could open is never published.
- **The public API key** used to download shares is an identifier, not a
  credential. It grants no access to anything not already public.
- **A share is a bearer-link snapshot, not delivery to a person.** Nothing
  authenticates the recipient, later edits do not propagate, and nothing
  counts reads. Revoking stops future downloads. It cannot retract an item
  already imported or erase a downloaded copy.

## Nearby sync

Design: [nearby-sync-design.md](./nearby-sync-design.md). Two Rowel apps on
one network sync the lockboxes they share directly, with no account in
between. Desktop only. The code is in `nearby/`. It runs only while the app
is unlocked and the switch in Settings › Sync is on. Off or locked, the app
opens no socket for it.

### How it works

- **Identity.** Each install has one Ed25519 key, made on first use and kept
  in an owner-only file (`atomic_write_private`), and a self-signed
  certificate over it made at every load (`nearby::identity`). The device id
  is the SHA-256 of the certificate's public key info. The key is not sealed
  under the master password: it names the install, not the user, and opens
  nothing.
- **The channel.** TLS 1.3 only, ALPN `rowel-nearby/1`, both sides presenting
  a certificate, on rustls (`nearby::channel`). The key exchange is
  X25519MLKEM768, X25519 combined with ML-KEM-768; with a peer that does not
  offer it, an older Rowel, it is X25519 alone. There is no CA. Any single
  certificate is accepted as the peer's, and the handshake signature is
  verified against the key in it, with Ed25519 the only scheme offered or
  accepted. The handshake therefore proves one thing: the peer holds the key
  its device id names. A dialler that knows which device it wants names it,
  and the handshake fails on any other before the dialler has shown its own
  certificate. Every connection is a full handshake (no resumption, no
  tickets), and both ends export from it a 32-byte *binding* that only they
  hold, new for every session.
- **Framing.** Whole messages in frames of at most 1 MiB. The receiver
  states the most it will take and refuses a longer declared length before
  allocating. Every read and write has a 30-second stall deadline.
- **Proof of a lockbox key.** A device proves it holds a lockbox's key with
  `HMAC-SHA256(proof key, binding ‖ role ‖ key id)`, compared in constant
  time (`nearby::trust`). The proof key is a subkey of the lockbox's key
  (`VaultKey::nearby_proof_key`). The key id, which names the lockbox on the
  wire, is an HMAC under another subkey and reveals nothing about the key.
  It is sent only inside TLS: by a dialler to a device whose advertisement it
  recognized, and by an answerer only for a proof that verified. The binding
  makes a proof valid on its own session only, so it cannot be replayed
  later or forwarded by a device in the middle, whose two halves have two
  bindings. The role keeps it from being handed back to its sender. Between
  two devices that both hold the lockbox no KDF salt is sent, so a proof
  gives nothing to guess the master password against.
- **The advertisement.** Service `_rowel-sync._tcp` over mDNS, under an
  instance and host name that are random per session. Its TXT record holds
  the protocol version, a random 16-byte nonce, and for each lockbox key the
  device holds (current and retired, at most 16) an 8-byte tag
  `HMAC(discovery key, nonce)` and the device id XORed with another HMAC
  under the same key. The discovery key is a subkey of the lockbox's key
  (`VaultKey::nearby_discovery_key`). A device that holds the key recognizes
  the tag and reads the id. To anyone else the record is a nonce and noise.
  It names no device, owner or lockbox, and two sessions of one device
  cannot be linked through it.
- **The listener.** One TCP listener on an ephemeral port, IPv4 on every
  interface, open only while nearby sync runs. A connection from an address
  that is not private, link-local or this machine is closed before TLS. At
  most 16 connections are open at once, and each has 15 seconds from its
  first byte to the end of its handshake.
- **Who is shown what.** A device dials only a device whose advertisement it
  recognized, expecting the id the advertisement named, so a record copied
  from a real device and pointed at another address fails at the handshake.
  The dialling side proves first, and only for the lockboxes it recognized.
  The answering side proves back exactly the ones that verified. A device
  that connects with nothing proved receives `hello` and `trust/done`: no
  key id, no proof, no lockbox name.
- **What is synced.** Only a lockbox proved both ways under its current key
  on this connection. A message about any other is a protocol error that
  ends the connection. Packs are the sealed bytes an account would hold, at
  most `MAX_PACK_BYTES`, read only after a key was proved and opened only
  under the lockbox's own key. Org lockboxes are never offered.
- **Retired keys.** A device on a key the other has retired proves it under
  that old key (`trust/proof-retired`). On asking (`adopt/ask`) it is handed
  an empty pack under the current key: the key descriptor and no row of the
  lockbox. It adopts the new password from that.
- **Remove.** A removed device's id is kept per install. It is not dialled,
  a connection with it ends before its next step, and one from it is closed
  as soon as TLS identifies it. Remove is local and never crosses the wire:
  a list that travelled would let any key holder, a removed device included,
  cut the owner's devices off from each other.
- **One writer at a time.** Each side writes only its own lockbox. Every
  local step (read the state, pack, merge) takes the process's one run
  claim, the one a cloud run, a password change and a "delete everywhere"
  take, for that step alone and never across a network wait. While it is
  held a lockbox switch is refused and a password change waits. A step on a
  lockbox that is not the open one opens its own connection with the key the
  ring holds. Before every
  step the device must be neither removed nor paused, and the lockbox's
  keys, read again under the claim, must be the ones the connection proved.
  Otherwise the connection ends. No error text crosses the wire.
- **Locking** or a lockbox switch stops nearby sync: the advertisement is
  withdrawn with an mDNS goodbye, and the listener and every connection
  close. A run in flight fails at its next read or write. A merge is one
  transaction, so nothing is left half-written.

### What each party can do

- **Someone on the network path** (hostile Wi-Fi, a spoofed ARP or DNS
  answer). Sees that two devices talk, when and how much. Does not see the
  certificates, which TLS 1.3 encrypts, or the content. To sit in the middle
  it must end two TLS sessions on keys of its own. Against a dialler that
  names the device it expects, the handshake fails, and its two halves have
  two bindings, so a key proof it relays does not verify. It can deny
  service: drop the connection, or stall it until the deadline.
- **A stranger's Rowel on the same network.** Can connect, since the channel
  accepts any certificate. It cannot prove a lockbox key it does not hold.
  It can hold connections open, 16 at a time and 15 seconds each, which
  keeps the owner's devices out for as long as it continues, and send
  messages up to the size the receiver accepts (64 KiB for a control
  message).
- **Anyone listening on the network.** Sees that a Rowel app is unlocked
  with nearby sync on at an address and port, for how long, and how many
  lockbox keys it holds (the number of tags). Not which lockboxes, whose, or
  which device. Turning nearby sync off hides that too.
- **A removed device of the owner's.** Keeps what it holds and can still
  prove the key to any device it was not removed on. From a device it was
  removed on it gets a closed connection.

### Residual risks of nearby sync

- **Removing a device does not erase what it holds.** A device that has
  synced a lockbox keeps its copy, readable with the master password. Its
  copy goes out of date only after a master-password change, after which it
  can no longer prove the current key.
- **A holder of a retired key is handed the new key descriptor.** After a
  master-password change, a device on the network that proves the previous
  key, and is not removed, gets the new KDF salt and an empty lockbox when
  it asks. That is a target for guessing the new password offline at
  Argon2id's cost. No row of the lockbox goes with it. A change made because
  a device was lost still needs a strong new password. An ended recovery code
  and a copy that carried its slot also yield a retired key, so their holder
  can ask for the same. A device still on that key proves it as its current
  one and syncs with them until it has followed the change.
- **The identity key is a file.** A process running as the same user can
  copy it and present the device's id from elsewhere. The id alone is
  trusted with no lockbox.
- **Remove holds only where it was made.** The owner's other devices sync
  with a removed device until it is removed on each, and pass on what it
  writes. Removal is by device id, so a new install is a new device.
- **Deleted items can come back after 90 days apart.** Tombstones are
  reclaimed after 90 days. A device that syncs with nothing for longer, then
  meets another, hands back what was deleted meanwhile.
- **A device of the owner's can hold a connection open.** One that stops
  mid-sync holds a connection slot until a read stalls for 30 seconds, but
  not this device's run claim, which is held for one local step at a time. A
  paused device keeps trying every 30
  seconds, and its connections are closed as soon as TLS identifies it.
- **Clocks.** A run between devices whose clocks differ by more than five
  minutes is refused before anything moves. Within five minutes, a fast
  clock still decides which of two close edits survives, as it does through
  an account.
- **Presence means advertised.** A device shows as present while its mDNS
  record is seen, which can outlast the device by the record's lifetime. A
  sync tried with it meanwhile fails and is retried later.

## The browser extension

Desktop only, and off until the user turns it on in Settings.

Rowel's extension is a fork of KeePassXC-Browser, in `extension/`
([browser-extension.md](./browser-extension.md)). It keeps upstream's
protocol, cryptography, form detection and content scripts, and changes the
branding and identity. It runs in Chrome, Edge, Brave, Vivaldi and Firefox
through native messaging, and in Safari on macOS as an app extension shipped
inside Rowel.app ([safari-extension.md](./safari-extension.md)). The app's
side is the broker (`src-tauri/crates/broker`, hosted by `browser/`).

The browser is a larger and more exposed process than the webview, and it is
not Rowel's. This is a separate trust boundary.

### Which extensions can connect

The app registers a native messaging host named `app.rowel.browser`
(`src-tauri/crates/broker/src/manifest.rs`). Its manifest lets in exactly
these extensions:

| Browser | Extension id |
| --- | --- |
| Chromium, from the Chrome Web Store | `aajfpjaphnegnekpggjnocmgbhkabeke` |
| Chromium, unpacked build (id derived from the key pinned in the extension's manifest) | `dimghkhcdfaokfingegmgbnpnpcoeofj` |
| Firefox | `browser@rowel.app` |

With **Also work with the KeePassXC-Browser extension** on (the default),
the app also registers under KeePassXC's host name,
`org.keepassxc.keepassxc_browser`, for the stock extension's store ids. A
manifest at that location that is not Rowel's is never overwritten or
removed. On a machine that also has KeePassXC, Settings reports that browser
as a conflict and it stays KeePassXC's.

The id list is enforced by the browser when it launches the host. It does
not stop another local process from connecting to the socket directly; the
association below does.

### What an extension can reach

What the user could copy out of the app for the site in front of them:

- **Logins for the page.** A login can hold several websites, each under
  one of three match rules, and a page gets the login when one of its
  websites admits the page by its own rule (`host::login_matches`):
  - **site** (the default): the website's host or a subdomain of it.
    `accounts.example.com` gets `example.com`'s login, not the reverse, and
    `notexample.com` gets neither. A website under a public suffix (`com`,
    `co.uk`, `github.io`) is served to no page beneath it.
  - **exact**: the website's host and no other, a leading `www.` on either
    side not counting. `example.com` and `www.example.com` are one host;
    `accounts.example.com` is another. The `www.` that does not count,
    here and under site, is one label in front of a name that has an
    owner: `www.www.example.com` is a subdomain like any other, and
    `www.github.io` is not `github.io`.
  - **never**: no page. The website stays on the login, for the user and
    for search, and is never filled.

  Under site and exact, scheme and port count (`host::site_matches`): an
  `http://` page is served only a login saved for `http://` (except on
  `localhost`, `127.0.0.1` and `::1`), one saved with no scheme (`bank.com`)
  is read as saved for `https://`, and one saved with an explicit port is
  served only to that port. A rule this build does not know, written by a newer one, fills
  nothing. A login with no website is held to its passkey's rpId under the
  site rule.
- **The rules are enforced in Rust.** The extension is handed only the
  logins the host has already matched; nothing it sends can widen the
  match, and `never` is a refusal in the broker (`lockbox::logins_in`), not
  a preference the extension honours. The same rule decides for the app,
  for a headless broker (`rowel serve`), and for a fill an agent's grant
  covers.
- **The match is made on sealed data.** It uses the websites inside the
  item's sealed payload, with their rules, after it is opened. The
  plaintext host columns (`url_host`, and `url_hosts` with every website's
  host) only pick candidates, and carry no rules, so a row re-pointed at
  another site by someone holding the SQLCipher key is not served there,
  and a host listed there for a `never` website is not served either.
- **Also:** the current TOTP code of one of those logins, a password
  generated to the Settings defaults, the lock action, and saving a login (a
  new one for the page, or a new username and password over a login it was
  handed, which keeps every one of its websites and their rules as they
  were).
- **From every lockbox that fills beside the open one.** A person's
  extension — one not marked as an agent's, not in agent mode and not
  filling under a grant — gets the logins for the page from the open
  lockbox first and then from each other lockbox the ring holds a key for
  that is not an org lockbox and whose **Fill from this lockbox when
  another is open** switch is on (`aside::filling`), each decided by the
  same rule on that lockbox's own store with its own key
  (`browser/beside.rs`), and only under a pairing that roams (see
  [Association](#association)). A login from another lockbox carries that
  lockbox's name as its `group` and an id that names the lockbox
  (`<lockbox id>:<item id>`). Its code is read from that lockbox, and a
  save over it is written there, with a fresh modification time, and that
  lockbox then syncs. A new login is saved to the open lockbox. Which
  lockboxes a request reaches is decided in the broker
  (`Connection::admit_fill`), for every host. A fill does not wait on a
  sync run: the open lockbox's own run goes on beside it. Only while
  something that may open another lockbox holds the run claim for more
  than 300 ms (a move, a nearby step, a password change) does the page get
  the open lockbox's logins alone. A lockbox that will not open is left
  out. A lock while the others are read hands nothing over and writes
  nothing.
- **Whether the vault holds a passkey for the page's site** (`has-passkey`):
  a yes or a no for the rpId the page may claim, checked as a sign-in checks
  it ([Passkeys in the browser](#passkeys-in-the-browser)), never which
  accounts or how many. Refused to agents and sidecars, and in agent mode.
  Nothing is used, so nothing is logged.
- **Association required.** Every one of these except a generated password
  needs an association, the lock included, so a stranger on the socket
  cannot end the user's session.
- **Not reachable:** a list of the vault, or any other kind of item.
- **Nothing while locked.** Every request except the key exchange is refused
  before it is opened. A locked vault does one thing for the extension: it
  brings the app forward to be unlocked, or, for a person's click in the
  extension's popup, puts up the biometric prompt with the app left where it
  is ([Unlocking from the browser](#unlocking-from-the-browser)). Lock and
  unlock are pushed to every connected extension.

### Passkeys in the browser

A page's `navigator.credentials.create` or `.get` reaches the host through
the extension as the page's options plus the page's origin. The host acts as
the WebAuthn client (`browser::passkeys`):

- The origin must be `https://` (or `http://localhost`).
- The rpId the page claims must be the origin's host or a registrable suffix
  of it: `login.example.com` may claim `example.com`, not `co.uk` and not
  `other.example.com`. Related origins are not supported: Rowel's extension
  does not look them up, since that would be a request to whatever address
  the page names as its rpId, and a `relatedOrigins` list another extension
  sends is not read. A related origin is refused as any other.
- `clientDataJSON` is written by the host, so the page does not choose what
  is signed.
- The authenticator is the vault's own (see [Passkeys](#passkeys)). The
  private key stays in the core, and the attestation or assertion goes back
  inside the sealed reply.

Every ceremony is asked for, in a dialog that names the rpId the passkey is
for and, under it, the page that asked, so a subdomain asking for its
parent's passkey is visible. An unanswered dialog is refused after a minute.

- **One decision at a time.** The dialog uses the same slot an `associate`
  waits in. A second ask of either kind while one is up is refused, not
  queued.
- **The account is shown.** A sign-in names the account. When the vault
  holds several passkeys for the site that the request admits, the dialog
  offers the choice, and the request is narrowed to the one picked before
  the authenticator sees it.
- **Refused before asking.** A registration whose `excludeCredentials` names
  a passkey the vault holds, and a sign-in whose allow list matches nothing,
  are answered without a dialog.
- **Where a new passkey goes.** On the one login for that site, or on a new
  login when there is none or several.
- **Session pinning.** The write is pinned to the session the ceremony began
  in. A lock or a lockbox switch while the user decides fails it.
- **The open lockbox only.** A sign-in uses the open lockbox's passkeys and a
  registration saves to it. The lockboxes that fill beside it are not asked.

A page's conditional request (`mediation: 'conditional'`, passkey autofill)
is offered in the page's login dropdown when the vault holds a passkey for it:

- **Asked first, by a yes or a no.** The extension asks `has-passkey` for the
  rpId the page claims and the asking frame's own origin, checked as above,
  and only from a frame of the top page's origin, outside agent mode. The
  answer names no account.
- **Picked by the person.** The row is in the extension's closed shadow root
  and is taken only from a trusted click or key. Picking it lets the page's
  request go on as the sign-in above, so the dialog still asks and picks the
  account. A page could make the same request without a conditional one, so
  this lets it ask for nothing new.
- **What the page learns.** A request Rowel cannot serve goes to the browser
  at once, and a page script that watches the browser's
  `CredentialsContainer.get` sees that. So a page can tell whether Rowel,
  connected and unlocked, holds a passkey for its own rpId or a parent domain
  it may claim, though not for whom, and nothing about any other site.

### Unlocking from the browser

The popup's **Unlock Rowel** sends the extension's unlock request
(`get-databasehash` with `triggerUnlock`, outside the sealed message) with
`biometricUnlock` beside it. On macOS, with biometric unlock enrolled,
offered for the lockbox in front and not refused for the master password
falling due, the app has its lock screen run the biometric unlock it already
has, and does not bring the window forward (`browser::unlock`). Anything else
brings the window forward as a plain unlock request does: no enrollment,
Windows (Hello's prompt for an app behind the browser has not been verified
to come up in front of it), Linux, the password due, a cancelled or failed
prompt, a lock screen busy with an attempt of its own. `rowel serve` has no
biometrics and treats the request as before.

- **One unlock.** The lock screen runs the attempt its own Touch ID button
  runs (`unlock_biometric`): the keychain's gate, the re-entry rule, sync on
  unlock and the way into the vault are that path's. Rust has no second way
  in, and the lock screen tells Rust only how the attempt ended
  (`browser_unlock_finished`, under the id Rust gave the ask).
- **Who can put the prompt up.** While the vault is locked the host cannot
  tell who asks: the association keys are inside the vault. Any process that
  reaches the socket, any extension the browser launches the host for, and a
  compromised browser profile can ask. The Rowel extension asks only for a
  click on one of its own popup pages, which no page and no content script
  can send as, and never in agent mode; its in-page icons, its keyboard
  shortcut and a field a page focuses send the plain request. A connection
  that has proved itself as an agent, a sidecar or an extension marked
  **Used by an AI agent** brings the window forward whatever it sends, for
  as long as it is up. A connection that has proved nothing yet, as after
  the app started locked, is taken at its word.
- **How often.** One prompt per request, and none while one stands: every
  request until the lock screen answers, or for a minute with no answer, is
  ignored. After a cancelled prompt, requests bring the window forward for
  ten seconds instead. Something asking in a loop gets a prompt each time the
  person dismisses one and ten seconds pass, and nothing more.
- **What passing it gives.** The vault unlocked, exactly as an unlock in the
  app leaves it: an associated extension then gets what it gets from any
  unlocked vault ([What an extension can reach](#what-an-extension-can-reach)),
  and anything without an association gets nothing it did not get before. The
  prompt is the lock screen's own and says it is Rowel unlocking; it does not
  say who asked.

### Association

An extension asks when no lockbox that answers it holds its key. The app
comes forward with a dialog, one ask at a time and refused after a minute
unanswered. The extension is let in only if the user gives it a name.

- **What is stored.** The name and the extension's identification key, as a
  row inside the lockbox that was open when it was let in
  (`browser::clients`), sealed with the rest of it. The protocol never has
  the extension sign with a private half, so the key is the whole
  credential.
- **Scope.** An association is stored in one lockbox. In the open lockbox
  it admits the client as it always did, whatever its kind, to that
  lockbox. Whether it is good beyond its own lockbox depends on where it
  was made (`Workspace::pairings_roam`). One made in a lockbox without
  agent access **roams**: the browser is the user's own in every lockbox
  that fills, so it is served from the open lockbox and from each that
  fills beside it, whichever of them is open. One made in a lockbox with
  agent access on stays in that lockbox: it fills from it while it is open
  and from nowhere else, because that is the lockbox an agent's browser is
  paired in, and nothing but a mark the user may not have set tells that
  browser from their own. A roaming pairing admits a person's extension
  and nothing else: not an agent, not a sidecar, not an extension marked
  as an agent's (`Client::fills_for_a_person`), and not an extension in
  agent mode or filling under a grant, which are refused as not
  associated. A browser that holds several pairings is the open lockbox's
  record of it, kind and mark included, and reaches every lockbox when any
  pairing it presents roams. The keys a connection showed that a lockbox let
  in are kept for that connection, since a code and an update carry none,
  and each is checked against the lists again on every request. A lockbox with its fill switch off, an org
  lockbox, and one whose key is not in the ring lend no pairing and admit
  nobody but while open.
- **Only what a lockbox holds widens the reach.** Which lockboxes a fill
  reaches follows from the mark on the client and from which lockbox let
  it in. What a request says of itself (agent mode, a grant id) can only
  narrow it to the open lockbox.
- **Checked on every request.** Each request presents the keys inside the
  sealed channel, and they are checked against the open lockbox's list and
  against the roaming pairings of the lockboxes beside it. Those lists are
  read once per session and kept in memory for the session and the set of
  lockboxes they were read from (see [In memory](#in-memory)); a client is
  let in, marked or forgotten only in the lockbox that is open, and leaving
  that lockbox ends the session, so what is kept cannot outlive a change.
  Forgetting an extension in Settings › Browser & agents (which lists the
  open lockbox's clients), switching to a lockbox it is paired with
  nowhere, or turning off the fill switch, or turning on agent access, of
  the lockbox it was let into, ends that pairing's reach at its next
  request. Turning **Fill logins in your browser** off ends an extension's
  open connections at their next request, whatever the Agents switch says.
- **The hash it is told.** An extension keys its associations by the hash
  of the lockbox it paired with, and proves one only under the hash it is
  told. `get-databasehash` tells it the open lockbox's hash, unless the
  extension holds no association under that one and holds one under the
  hash of a lockbox that fills beside it and whose pairings roam (its
  `connectedKeys`), whose hash it is told instead (`Host::roaming_hash`).
  The hash is a digest of the
  lockbox's id, which the extension learned when it paired, and telling it
  admits nothing: the key is still checked as above.
- **What that pairing reaches.** A key only a lockbox beside the open one
  holds is good for a person's fill (logins, their codes, an update of one) and
  for locking the vault. Every other action is refused it as an unpaired
  client's is: a passkey ceremony acts on the open lockbox, which never let
  the extension in.
- **A lock during a fill.** The open lockbox's logins are read first and the
  others' after them. A lock in between drops the whole answer, the open
  lockbox's logins included.
- **One session per request.** A request is let in and answered within one
  session of the vault (`Host::session`, the app's session epoch). A lock or
  a switch to another lockbox while the pairings are read lets nobody in,
  and one that lands before the answer is ready drops the answer, so a
  client the open lockbox let in is never answered from the lockbox that
  took its place.

### Transport

- **When the app listens.** While **Fill logins in your browser** or the
  **Agents** switch is on (`BrowserSettings::client_access`); with both off,
  the default, it opens no socket. Sharing the socket shares no permission:
  a client's stored kind is checked against its own switch when it is let
  in and on every request (`ClientAccess::check`), so with only Agents on
  an extension is refused, and with only autofill on an agent and the
  command line are. Only autofill writes the native messaging manifests,
  serves Safari's socket and lets a locked app be asked to unlock. Once
  bound a socket stays for the life of the process, and with both switches
  off nothing that arrives on it is answered.
- **macOS and Linux.** A local socket beside the vault, created owner-only
  (`browser.sock`, mode `0600`).
- **macOS, for Safari.** A second socket, served identically, in the App
  Group container the app shares with its Safari extension
  (`~/Library/Group Containers/UFBL3F444A.app.rowel.desktop`, `0700`), which
  is the one place that sandboxed extension can connect to. Any process of
  the same user can reach it, as it can the first.
- **Windows.** A named pipe whose name carries a digest of the data
  directory, created owned by the user under a protected DACL that lets that
  user and SYSTEM alone open it. The name is predictable, so the relay and
  the `rowel` CLI check that the pipe they reached is owned by the current
  user before a frame crosses.
- **The relay.** The native messaging manifest names the app's own binary.
  Launched by the browser, it relays frames between the browser's stdio and
  the socket. It holds no key and reads nothing.
- **Encryption.** Every message after the key exchange is a NaCl box
  (X25519, XSalsa20-Poly1305) under keys the extension makes per browser
  session, with a fresh nonce per request and the reply sealed under that
  nonce plus one. In the clear: the key exchange, a refusal's error code,
  and the lock and unlock signals.

### What it does not defend against

- **A compromised browser profile, or a malicious extension holding an
  association key.** While a person is driving, it can pull every login it
  asks for by URL, ask for URL after URL, and overwrite the password of any
  login it was handed — in the open lockbox and, when it was paired in a
  lockbox without agent access, in every lockbox that fills beside it. A
  fill asks nothing, and URL matching is the only guard. This is the same
  position as KeePassXC's. Turning a lockbox's fill switch off keeps it out
  while another lockbox is open. In agent mode each fill is a grant and
  needs a dialog or a standing rule (see [Agents](#agents)), from the open
  lockbox alone.
- **An agent's browser that is not marked as one** is a person's extension
  to the host, and an agent driving it can turn the extension's own agent
  mode off. Paired in the lockbox kept for agents (agent access on), it
  then fills from that lockbox's logins without a grant, as before, and
  from no other lockbox: that pairing does not roam. Paired in a lockbox
  without agent access, it could already read that lockbox without asking,
  and it now reaches every lockbox that fills. Pair an agent's browser in
  the agents' lockbox, and mark it **Used by an AI agent** when pairing it,
  or in Settings (see
  [Which fills are an agent's](#which-fills-are-an-agents)).
- **With passkeys it gets less.** It can ask for a registration or an
  assertion for any site, but each needs a click in the app's dialog, which
  names the site, and nothing it can ask for returns a private key. It can
  also learn, site by site, whether the vault holds a passkey there
  (`has-passkey`).
- **It can put up the biometric prompt** while the vault is locked, on macOS,
  one at a time and with a pause after each dismissal; only a person passing
  it unlocks anything ([Unlocking from the browser](#unlocking-from-the-browser)).
- **The association key is stored in the clear** in the browser profile. A
  process running as the same user can read it and present it.
- **A local process running as the same user** can connect to the socket
  and ask to associate. It gets nothing unless the user approves the dialog.

## Agents

Desktop only, and off until the user turns on two switches. This section
covers what the extension's agent mode, the `rowel` command line and the
local socket let an AI agent do with the vault, and what is logged. The user
guide is [agents.md](./agents.md); the command line is in [cli.md](./cli.md).
The SSH agent signs under the same grants, behind a switch of its own
([The SSH agent](#the-ssh-agent)).

It covers three things in this repository: the broker inside the app, the
headless broker (`rowel serve`), and the app's and command line's client
side of a Rowel Server. The Rowel Server itself is a separate product whose
code is not in this repository.

### Two properties of a lockbox

Rowel's claim is that no backend holds a lockbox the user makes: it is
sealed under a key derived from the master password. An unattended agent
conflicts with that claim, because something other than the user would have
to open an item while nobody is present. Two properties of a lockbox are
therefore kept separate and visible.

- **Where the key lives.** A lockbox the user makes is *device-held*: its
  key derives from the master password, it syncs as an opaque pack through
  an account the user owns, and no server can read it. An *org lockbox* is
  server-held: its key is escrowed to a company's Rowel Server so that the
  server can act while nobody is present (see
  [Org lockboxes](#org-lockboxes)). Nothing on the device serves an agent
  while the vault is locked.
- **Whether agents may use it.** Every lockbox has an agent-access switch,
  *Agents can use items in this lockbox* (`Workspace.agents` in
  `workspaces.json`, off by default, local to the device). Above it is the
  **Agents** switch in Settings › Browser & agents
  (`settings.browser.agents.enabled`, off by default). Both must be on.
  `AppHost::request_grant` refuses a lockbox with agent access off before
  policy is consulted.

The two are independent. A device-held lockbox with agent access on serves
agents only while the app is unlocked and a person approves or has written a
standing rule. The recommended setup is a dedicated lockbox for the items
agents need.

**Agents are served from the open lockbox alone.** A lockbox's third switch,
*Fill from this lockbox when another is open*, is a person's: it decides
whether the user's own autofill reaches the lockbox while another is open
(see [One master password for every lockbox](#one-master-password-for-every-lockbox)).
An agent client, a sidecar, an extension marked as an agent's, an extension
in agent mode and every fill under a grant are answered from the open
lockbox and no other, whatever that switch says, because the grants, the
rules and the audit chain live there; the broker decides it for every host
(`Connection::admit_fill`), and another lockbox's association never admits
them. A browser paired in a lockbox with agent access on is held to that
lockbox too, marked or not, since that is where an agent's browser is
paired. So a lockbox kept open for agents leaves the person's autofill
working from their other lockboxes, for a browser paired in one of those,
and its own logins fill for the person's extension while it is open and,
with its switch on, while another one is.

### Which fills are an agent's

Rowel decides, not the browser. An extension marked **Used by an AI agent**
(in the pairing dialog or in Settings; `Client::driven_by_agent` in the
lockbox's client list) has every fill and TOTP step handled as agent mode
whatever it sends. An agent driving that browser gains nothing by turning
the extension's own switch off. A pairing under a new key is a new pairing
dialog, where the mark is offered again.

### What each client can read

For a device-held lockbox with agent access on:

| Client | Reads |
| --- | --- |
| The app | Plaintext, while unlocked |
| The browser extension (kind `extension`) | The logins for the page in front of it, after URL match, from the open lockbox and, under a pairing made in a lockbox without agent access, every lockbox that fills beside it; in agent mode or under a grant, the one item the grant admits, from the open lockbox |
| A local agent (`rowel mcp`, kind `agent`) | No value. Grant ids and states, and the title and username of the items a grant admits |
| A local sidecar (`rowel run`, `rowel proxy`, `rowel redact`, `rowel hook post`, kind `sidecar`), once the host has enrolled it | The value of one field per `resolve`, for a grant that is active and covers that item at that place in that mode |

**A client of kind `agent` never receives a secret value.** Only `extension`
(to fill) and `sidecar` (to inject) do, and only for the items a grant
names. An agent is refused every action whose reply carries a secret
(`get-logins`, `get-totp`, the passkey ceremonies, `resolve`) by its kind,
so an MCP tool result contains no value by construction, not by filtering.

**No client says which kind it is where that matters.** A client states its
own kind when it asks to be let in, and the pairing dialog lets in an
extension or an agent on that word. It never lets in a sidecar: a person at
a dialog cannot tell the command line tool from a program that says it is
one, and a sidecar's word about where a value is going is believed at every
`resolve`. A sidecar is let in by the host alone
([The command line's keys](#the-command-lines-keys)).

### What this replaces

The usual way to give an agent a secret is an environment variable on its
machine. On an agent's machine that variable:

- can be read by the agent with one shell call, including when a web page
  tells it to;
- is valid for the machine's lifetime, every task and every endpoint;
- is unattributed: the upstream API sees the key, not the run or the person;
- cannot wait for a person before a sensitive action;
- cannot log into a website;
- leaks through transcripts, logs, screenshots and child processes;
- is rotated by redeploying, which invalidates it everywhere at once.

Grants, modes, approval and the log below address each of these. For a
deterministic service a key in the environment is adequate.

### Grants

With both switches on, a fill in agent mode is a *grant*
(`rowel_broker::grant`): this client may use this item at this origin in
this mode until this time.

**Policy.** `rowel_broker::policy` is deny-by-default. The baseline rule lets
any client *ask* to fill any login of the lockbox for a 15-minute window.
The lockbox's standing rules are checked alongside it. A request that policy
does not cover is denied, not asked: asking is itself something policy
grants, so an agent cannot prompt the person for items it was never meant to
touch.

**The dialog.** The person answers one of:

- **Allow once.** The rule's 15-minute window, and for a command a single run
  in it (**One run of a command**, below).
- **Allow for this run.** Further requests carrying the same run id are
  allowed for at most 8 hours. The run id is the agent's own claim, so the
  8-hour cap is what bounds an agent that lies about it.
- **Allow for N days.** Writes a standing rule for that client, that login
  and that site. Rules are sealed in the lockbox's `meta` (`agent_rules`)
  and are local to the device, because a rule names a client key that exists
  only there. They are listed and removable in Settings › Browser & agents.
- **Deny.**

**Floors.** Cards and identities require a biometric prompt (Touch ID or
Windows Hello) or the master password on top, and no rule lowers that. A
passkey ceremony always asks, agent or not, because the tap is the
user-presence gesture.

**Rate limits** (`policy::Limits`). A client that reaches a person more than
ten times a minute, or is refused three times in a row, is slowed down with
no dialog.

- The limit is the first thing a request meets (`agents::decide`), and every
  refusal after it counts toward the cool-down.
- A client being held back leaves one `rate_limited` row per stretch,
  however often it asks, so it cannot grow the log without bound.
- A request served from a grant the client already holds, or sent back
  because another dialog is up, counts toward neither limit.
- A change of either switch resets every client's count.

**Scope of a grant.** One login at one origin.

- An agent that names a site is offered the logins whose plaintext host
  columns name it, without a payload being opened. What the grant then
  fills is decided at the fill by the login's sealed websites and their
  rules ([What an extension can reach](#what-an-extension-can-reach)), so a
  login offered for a website it is never filled on is never filled there.
- A second request for the same page is served without asking, and so is
  the TOTP step.
- A page that shows the secret as text ends the grant (`exposed`). The
  extension scans the page after the fill and again after the submit, clears
  the fields and reports it. The scan covers same-origin frames and text
  only: no shadow roots and no pixels.
- The extension's own in-page UI is hidden for the duration, so the agent
  cannot drive the extension itself.
- Grants are in memory only. A lock, an auto-lock or any change of the open
  lockbox drops every one.

### The consent slot

A grant ask uses the same slot as an `associate` and a passkey ceremony: one
security decision on screen at a time, given up after a minute unanswered.

- **Unanswered is not refused.** The client is told `GrantUnanswered`, and
  it does not count toward the denial cool-down. Three dialogs missed while
  away do not lock an agent out. An explicit no counts.
- **A busy slot.** A grant request or an `associate` that finds the slot
  taken is told to retry after a delay. It is not queued or refused, and
  does not count against its rate limit, so a dialog another client holds
  can be neither jumped nor used to starve the one waiting. The reply names
  no grant.
- **Withdrawing.** The client that asked may withdraw its own ask
  (`withdraw-request`, from a second connection, by its key and the run id
  its request named), which closes the dialog. An MCP call that was
  cancelled or timed out leaves no dialog up. It reaches no other client's
  ask and no other run's.

### Releasing a credential

A credential is released (a fill or code served, a grant reused or activated
by a rule) only inside one critical section, under the session lock and then
the agents lock, and only if nothing about access changed since the request
was evaluated.

- The switch state is under the agents lock with an epoch beside it.
- Every change to either switch bumps the epoch, and revokes the active
  grants when the open lockbox's access is now off.
- Every release point re-reads both. A request that read "on" before a
  switch went off sees the bumped epoch and is refused.
- Locking, auto-locking or changing the open lockbox resets the state, bumps
  the epoch, drops the grants and closes the open dialog.

### Agent clients and the MCP server

A coding agent reaches the same socket through the `rowel` command line
(`rowel mcp`, a stdio MCP server for Claude Code, Codex and Cursor). It
associates as an extension does, declaring what it is
(`hello { kind: "agent", platform }`). The dialog names the kind and
platform. An agent is refused while the Agents switch is off, and needs no
other switch: browser autofill can stay off.

- **Re-association.** An `associate` for a key the open lockbox already lets
  in is answered with its record and no dialog, because the key alone
  already admits any request (`require_association`). A forgotten agent, or
  one in a lockbox that never let it in, is asked about again at its next
  request.
- **Kind.** The kind is stored with the association and gates every later
  request. A client of kind `agent` may ask for a grant, wait on it, end it
  and list what its own rules let it see.
- **Logging into a site.** An agent's grant is approved in the same dialog,
  with the agent's stated reason shown as text. It reaches the browser
  extension as a content-free wake-up (`rowel-signal`) followed by a sealed
  fetch. The extension with a tab at that origin fills through the ordinary
  fill path. The first extension served under the grant claims it, and a
  second one asking under the same id is refused.
- **Session end.** When the grant ends (by expiry, by the agent, from
  Settings, by an exposure or by a switch going off), the extension deletes
  that site's cookies in the browser profile that filled it, in every cookie
  store and partition the browser lists. The dialog says so before the
  person allows. Safari's extension has no cookies API, so there this does
  not run.
- **Forgetting a client** removes its standing rules and every grant of
  that client's (`agents::forget_client_in`).

### API keys and env values

An API key or a `.env` value reaches a command or an HTTP request without
the agent holding it. The agent names it by a placeholder,
`rowel://<lockbox>/<item>/<field>`, which is a name and not a capability,
and asks for a grant in one of four modes, naming one place.

| Mode | The value goes | The place named |
| --- | --- | --- |
| `env` | Into one child process's environment | The full command line, the folder it runs in and the program it runs |
| `header` | Into an HTTP request header | Host, path and methods |
| `token` | Nowhere: a short-lived access token the app mints from it goes into an HTTP request header | Host, path and methods |
| `body` | Into an HTTP request's JSON or form body | One endpoint: host and path with no `*` |

The dialog shows that place. The person allows once, allows for N days (a
rule for exactly that command or request pattern, in that mode), or denies.

**The place must be showable whole and as it is** (`grant::Target::fits`).

- At most 2,000 characters (an origin, which may be a page's URL, is
  exempt).
- No control character. That includes a newline or a tab, which inside a
  quoted `sh -c` argument would separate statements that a terminal folds
  into one line.
- No format, separator or default-ignorable character, such as a
  bidirectional override or a zero-width space, which would make a line read
  differently from how it runs.
- A command line has no bare `*`, so it covers that line as written.
- Any other request is refused before anyone is asked (`agents::decide`). An
  approval a Rowel Server routes is held to the same check before it is
  shown.
- The dialog wraps the command line and puts its answers after the whole of
  it. A reason and a client's platform, which decide nothing, have such
  characters replaced by spaces.

**`env` always asks unless a rule names the full line**, because a child
process can print what it is given. A rule for `node deploy.js*` does not
match `node -e …`.

**A command is held to what it was, not only to its text** (`grant::Pin`).
The agent chooses the folder and the `PATH` a command starts with and can
write the files it names, so the same line can be another command a moment
later. An `env` request therefore carries a pin:

- the working directory, with its links resolved;
- the file the program is, looked up on the `PATH` by `rowel` itself, with
  its links resolved;
- a SHA-256 over the program's bytes, the path it was found at, and the
  bytes of every regular file an argument names, or names after its first
  `=`. In `sh deploy.sh` that is the script as well as the shell;
- in the same digest, when the program is itself a script, the interpreter
  its `#!` line names: its bytes and the path it is found at. For
  `#!/usr/bin/env node` that is `env` and the `node` it finds on the `PATH`
  the command starts with, and `env` is known by the name its links lead to
  as well as the one it is found under. That is one step, and those two
  shapes: a line that gives `env` more than a name is refused, and the agent
  is told to put the interpreter on the command line. Windows reads no `#!`
  lines, so there is nothing to follow there.

How the pin is used:

- The command line tool measures it (`rowel_cli::pin`): the MCP server when
  it asks, and `rowel run` when it asks and again right before it resolves.
  `rowel run` then starts the very path it measured, in the folder it
  measured, without looking the name up again.
- The broker compares, never the tool (`grant::pin_holds`). A standing rule
  whose pin differs does not apply, so the request is asked again. A held
  grant whose pin differs refuses the resolve, so a script rewritten while
  the dialog was up gets nothing.
- The pin in a request is only the asker's word. A false one gains nothing:
  the value is released on the pin the sidecar measured.
- The folder and the program are held to the same rules for being shown as
  the line.
- A rule a dialog wrote before there were pins is kept and listed, and
  answers nothing: its line is asked for again. An `env` request with no pin
  is refused.
- An operator's rule (`rowel serve`'s config, or a Rowel Server's) names a
  line and is for that line, wherever it runs and whatever its files hold.

A code signature is not checked in its place. It says who built a program,
not which script it runs: an interpreter is validly signed whatever it is
given, scripts carry no signature, much of what Homebrew, npm and cargo
install is signed ad hoc or not at all, and Linux has no equivalent. The
cost of a digest is one more ask after a tool is updated. What a pin does
not cover is under [Residual risks](#residual-risks-with-agents).

**`header` and `body` are separate**, because where the value goes decides
who ends up with it. An API reads a header as the caller's credential. It
takes a body as data, and an endpoint that stores or relays what it is sent
(a mail, a message, a gist, a webhook) passes that data to whoever the
request named, where the proxy's response redaction never sees it.

- A `header` grant covers no body and a `body` grant no header. The proxy
  names the place at every resolve (`ResolveTarget::Http` or
  `ResolveTarget::Body`), and the engine refuses a place the grant was not
  asked for.
- A `body` request names one endpoint. The dialog says the API may keep or
  pass the value on.
- A `body` approval is never kept as a standing rule (`Mode::may_stand`).
  The dialog offers no days, and the engine refuses an answer that brings
  some.
- A standing or operator rule for `header` does not cover `body`.

**`token` keeps the key in the app** (`rowel_broker::token`). The item's key
is an OAuth 2.0 refresh token, and the item names a token URL, a client ID
and, optionally, a client secret, which is kept and obscured like the key.

- A `token` grant is resolved at a header (`ResolveTarget::Http`) and covers
  no body. Its request names a place as a `header` request does, and an item
  with no HTTPS token URL or client ID is refused before anyone is asked
  (`TokenNotSetUp`, 49).
- The exchange (RFC 6749 §6) runs in the app's process, never in a sidecar,
  with the favicon fetcher's guards: a public HTTPS name whose addresses are
  all public, connected to those addresses, no redirects, a 15-second limit
  on the whole of it, the name lookup included, and a 64 KiB answer. It runs with no lock held, one at a time, and its
  outcome counts only if the vault did not lock meanwhile and the item still
  says the exchange that was made. A failure releases nothing
  (`TokenUnavailable`, 50) and is logged by the token URL's host and the
  reason, never with token material.
- The access token is held in memory per item until 30 seconds before the
  lifetime the provider gave (5 minutes when it gave none), dropped on lock,
  and not handed out once the item's key, token URL, client or scopes differ
  from what it was minted from. One that would end within those 30 seconds
  is never handed out (`TokenUnavailable`). Only it is released to the sidecar, as a counted use with a `used`
  row; the refresh token and the client secret never leave the app.
- A provider that rotates the refresh token gets the new one written into
  the item before the access token is released. The `minted` row and the
  write are one step, and if either fails nothing is released. The write
  does not wait on the grant: one that ended during the exchange is served
  nothing, and the item still takes the new refresh token. Only the
  device that minted holds the new refresh token at first: another device
  of the same lockbox holds the old, spent one, and its exchanges fail,
  until it syncs. A provider that takes a spent refresh token presented
  again for a stolen one revokes the new one with it.
- `rowel serve` refuses token mode (`TokenUnsupported`, 51), and
  `rowel admin rules add` will not write a token rule.

**Host patterns** (`grant::host_pattern_matches`). A host in an HTTP grant
or rule is exact, or `*.` and a parent. A `*.` match never reaches past one
registrable domain. The public suffix list, its private section included
(`github.io`, `s3.amazonaws.com`, `herokuapp.com`, `workers.dev`), bounds
every match, so `*.github.io` matches nothing and `*.amazonaws.com` matches
no bucket or EC2 host. A request for such a pattern, a bare `*` or an
address wildcard is refused before it is asked, `rowel admin rules add`
refuses to write one, and an approval a Rowel Server routes with one is not
shown to the person.

**Path patterns** (`grant::has_dot_segment`). A path in an HTTP grant or rule
is a glob over the path as sent. A path with a `.` or `..` segment matches no
grant and no rule, and no request may name one, however the segment is
spelled: the path is percent-decoded until it stops changing, a backslash is
read as a slash, and a segment is cut at `;`, `?` or `#` before it is
compared. So a grant for `/v1/public/*` does not cover
`/v1/public/..%2Fcharges`, which a server that decodes first takes for
`/v1/charges`. The broker makes the check at every release, whatever the
sidecar normalised. An encoded slash without a dot segment is allowed, since
APIs take names with slashes in them that way. What is left is under
[residual risks](#residual-risks-with-agents).

**Release.** The value is released by one protocol action, `resolve`, that
only a sidecar the host enrolled may send (`Client::permits`), under the same
switches and locks as a fill, for a grant that is active in the open lockbox
and covers that item at that place in that mode. Each resolve is a counted
use and an audit row naming the sidecar, the field and the place, never the
value. The grant is found by its id, whichever client asked for it: an agent
asks and the sidecar redeems, so what keeps a grant from being redeemed by
its own agent is that the agent cannot be a sidecar.

**One run of a command.** An `env` grant is good for one run, whether a person
or a standing rule allowed it, unless it was answered *for this run*, which
means the agent's session. The adversary is the agent: it holds the grant id,
writes the arguments of `rowel run` and can start it as often as it likes.

- A run is one `rowel` process, by the random id it makes as it starts and
  sends with every `resolve`. The first run served under the grant claims it
  (`Grant::served_to`), in the same step as the use's audit row, and every
  other run is refused, whatever field it asks for. The run keeps the grant
  for all its placeholders, so a command may take several values.
- The host enforces this, so it does not rest on `rowel run` ending the grant,
  which it does once it has its values. A `resolve` that names no run is
  refused under such a grant.
- The run id is the sidecar's word: a stolen sidecar key can name the same run
  twice. The agent has no such key.
- A claimed grant is never handed to another request; that request goes to
  policy. A standing rule issues a grant per run without asking, so what it
  allows is any number of runs of its line until it expires.
- The claim says nothing about what the command is. That is the pin's, above:
  a script the line names that is rewritten between the yes and the run is
  refused the value.

**The sidecars.**

- **`rowel run`** measures the command, resolves under what it measured, and
  starts that program. It sets the value in one child's environment and passes the
  child's output through a redactor that replaces the value and its common
  encodings (base64 in both alphabets, percent-encoding, JSON escaping) with
  the placeholder. The redactor holds back the last bytes it read, one fewer
  than the longest form of a value, whatever they are, so how soon output
  appears says nothing about a partial match. When no form of a value holds
  a newline, a match cannot span one, and everything up to the last newline
  read is settled and released at once; how far that reaches depends on
  where the output put its newlines, not on the values. This is what lets
  a stdio MCP server run under `rowel run`.
- **`rowel proxy`** listens on the loopback address only. It puts the value
  into the outgoing request's headers under a `header` grant (the minted
  access token under a `token` grant), or its JSON or form body under a
  `body` grant, and never into the URL. It sends the
  request straight to the host the grant covers, over TLS unless that host
  is this machine, and never through a proxy the environment or the system
  names, since whoever starts the proxy chooses its environment. It redacts
  the response.
- **`rowel hook`** rewrites `NAME=rowel://… cmd` into `rowel run` before the
  agent's shell runs it, and checks a command's output for a value released
  under a grant for the agent's session. Under a grant good for one run it is
  refused the value, the run being over, and the check is `rowel run`'s own
  redactor. The check measures the command again, so it is also skipped for a
  command that changed a file its own line names.

### The command line's keys

The command line holds two kinds of key. *Agent* keys are what `rowel mcp`
uses, and they cannot resolve a value. The *sidecar* key can, and the
model-facing surface never holds it.

- **Proved, not presented.** Each key is a pair. The lockbox stores the
  public half; the private half stays in the command line's store, and every
  connection carries a proof of it bound to that connection's two session
  keys (`rowel_broker::proof`). A record that proves is let in by that proof
  alone: not by its public key at `test-associate` or `associate`, and not
  by a key carried beside a request, which is still how an extension is let
  in. A new key exchange on a connection ends what was proved on it. A new
  agent or sidecar is let in only if it proves its key; only an extension
  is let in on a key it presents.
- **What a broker that is not the app learns.** `ROWEL_BROKER` and the
  socket in the data directory decide where the command line connects, and a
  process of the same user controls both. Such a broker is sent the public
  key and a proof good for its own session only. If it carries the frames on
  to the app instead, the proof holds for a session it can neither read nor
  speak on; it can still drop or repeat the sealed frames it carries.
- **Keys from before.** A key minted by an earlier release has no private
  half, and a lockbox that let it in lets in whoever presents it. The
  command line never sends such a key again: it proves a new pair and shows,
  with a MAC bound to the session, that it knows the old key, and the
  lockbox binds the record to the pair, on the log. A lockbox the updated
  command line has not reached yet still accepts the old key from anyone
  who lifted it earlier, and that holder can bind the record to a pair of
  its own first; the command line is then a stranger there and asks to be
  let in again. A host says it checks proofs inside the sealed channel, and
  one that does not is told nothing of the key.
- **The store.** Where the platform has a secure store, a record is
  written there or not at all: a store that can be read and not written
  does not push a key into a file, and a private half found in the file is
  not used. In the lockbox, the key each client proves is kept in a row of
  its own, so a build from before this one, which rewrites the clients' row,
  cannot strip it.

- **The sidecar is enrolled, never let in at a dialog.** A client that asks
  to be a sidecar must prove its key, and is then put to the host
  (`Host::enrol`), not to a person: the broker never raises the pairing
  dialog for one, and the app's dialog refuses one outright. Which key is a
  sidecar's is the host's to know and never the asker's to say.
  - *The app* has one sidecar, the `rowel-cli` it carries. When a sidecar
    asks, the app runs that program from beside its own executable (never
    the copy on the user's `PATH`, which is in their profile) and enrols the
    key the program prints (`rowel-cli sidecar-key`, `agents::enrol`). A
    portable copy carries no such program, so it runs none and enrols no
    sidecar: a file of that name beside it is not the app's. The
    program keeps the key it holds only when it is the one the app already
    had from it — the one it printed earlier in this run of the app, or the
    one the open lockbox's sidecar is enrolled under — and otherwise mints a
    pair then and there, replacing the record. So the key enrolled is never
    one the asker showed, and never one merely found in the record: a
    store that guards reading a record does not thereby guard replacing it,
    and a key put there by another program is one that program holds. The
    asker is let in only if the enrolled record is the one it proves; the
    tool, which asked under the key just replaced, reads its record again
    and is.
  - Both switches have to be on, and are the consent there is for it: the
    Agents switch and the lockbox's agent access. With either off nothing is
    enrolled and the tool is not run.
  - *`rowel serve`* enrols the keys its operator lists under `sidecars` in
    its config, and no answer to an ask enrols one.
  - A sidecar let in at a dialog before this — the tool's own, or one a
    program paired for itself — is stored as a sidecar and marked as nothing
    more (`Client::enrolled` unset): it is not let in by `test-associate`,
    and `resolve` is refused however it is admitted. The tool's own record
    is the one enrolled, when the tool proves the key its record held, so
    the rules naming it stay its rules.
  - An enrolled record is always one that proves its key, and is given
    values on nothing less (`Client::resolves`). It is never bound to a new
    pair on a show of knowing the key it is filed under, as a record from
    before proofs is: that key is public. Should an enrolled record lose the
    key it proves, it resolves nothing until its holder proves that key or
    the host enrols it again.
  - The app has one sidecar: enrolling a record ends the enrolment of any
    other in the lockbox. The tool is given ten seconds to say its key,
    since it waits on a lock file any program of the user's can hold.
  - What this leaves: anyone can make the app enrol its tool (which is all
    that asking does), and anyone can run `rowel-cli sidecar-key` and so
    replace the tool's key, after which the tool is enrolled afresh — and
    has to be listed afresh at any `rowel serve` that named the old key. A
    `rowel serve` config is its operator's file, and whoever can write it
    can list a sidecar, as they can write a rule. A program that can read
    the tool's private key is the tool, as below.
- **One agent key per platform** (Claude Code, Codex, Cursor), so each has
  its own name, standing rules and audit rows. The platform is what the MCP
  client calls itself in `initialize` (or `--platform`, `$ROWEL_PLATFORM`).
  This is attribution, not a boundary: any process of the user's can run
  `rowel mcp --platform codex` and ask as Codex.
- **Where they are stored.** On macOS, generic passwords in the login
  keychain (service `app.rowel.cli`, accounts `agent-<platform>` and
  `sidecar`). On Windows, Credential Manager entries of the same names.
  Elsewhere, files readable by the user alone,
  `~/.config/rowel/agent-<platform>.json` and `sidecar.json`, each replaced
  whole on write.
- **No biometric gate**, since the command line runs unattended. On macOS
  another program reading the keychain item makes the OS prompt the user.
  Windows and a file do not.
- **The grant id is a bearer capability** between agent and sidecar: 128
  random bits bound to one lockbox, one item set, one place and one mode for
  15 minutes. A process that reads it can resolve what the person allowed,
  and only while the grant is active; a command's, only until a run has
  claimed it.

### The SSH agent

Desktop only, and off until the user turns on **SSH agent** in Settings ›
Browser & agents (`settings.browser.sshAgent.enabled`). It answers to that
switch alone: not to the Agents switch, and not to a lockbox's agent access.
The guide is [ssh-agent.md](./ssh-agent.md); the code is
`rowel_broker::ssh` and the app's `ssh_agent.rs`.

**What listens.** OpenSSH's agent protocol, on `ssh-agent.sock` in the data
directory (mode `0600`, in the `0700` directory), or on Windows a named pipe
whose name carries a digest of the data directory
(`app.rowel.desktop.ssh-agent.<digest>`), created under the same owner-only
descriptor as the browser's pipe ([Transport](#transport)). The listener
starts the first time the switch is on, at launch or from Settings, under
the one-broker lock the shared listener takes (so never beside a live
`rowel serve` on the same data directory, and never from a portable copy
until a switch is changed in that copy), and stays for the life of the
process. With the switch off a new connection is dropped unanswered, and
one already open is closed at its next message.
Nothing is registered with launchd or systemd, and nothing sets
`SSH_AUTH_SOCK`.

**Who can connect.** Any process running as the user. There is no
association: the agent protocol has none, and every connection is the same
built-in client, *SSH on this computer* (`ssh::CLIENT_KEY`, a key no
association can claim). The connecting process is not named: a program
chooses its own name, so a name would be attribution and never a boundary.

**What it reads.** The open lockbox's `ssh` items, unsealed for each request
in the Rust process. Ed25519 and ECDSA (P-256, P-384, P-521) keys are
offered; RSA is not. Keys are listed from their public half, which OpenSSH
keeps in the clear, so listing opens none; a key encrypted with a passphrase
is offered when its item keeps one. A private key is opened, with the item's
own passphrase field, only for a sign request: once before anyone is asked,
so a key that does not open raises no dialog, and again to sign, neither
time under the session lock. None is held while a person decides. A locked
vault offers no keys. Outside the data
directory it reads `~/.ssh/known_hosts` (never writes it) to name a host.

**What is released.** A signature, never a key. Adding, removing and locking
keys, and every other request, are answered with `SSH_AGENT_FAILURE`.

**Every signature is a grant.** A sign request goes through the grant engine
as client *SSH on this computer*, the item the key's, mode `sign`, and a
target that names the signing key by its `SHA256:` fingerprint and what the
signature is for, read out of the data being signed:

- **A sign-in, by host and user**, only when the connection has bound the
  session with `session-bind@openssh.com` (OpenSSH 8.9 and later): the host
  key's signature over the session id is verified and remembered for that
  connection, binds follow OpenSSH's own rules (no bind after the sign-in's,
  at most 16), and the signed data must be a `publickey` request for a session
  the connection bound and for this key. The host is its key, by `SHA256:`
  fingerprint. Beside it goes a label for the dialog and the lists: the
  first plain name `~/.ssh/known_hosts` lists with that host key, or the
  fingerprint again when it is listed only hashed or not at all. The label
  decides nothing.
- **A namespace**, for an `SSHSIG` request (`ssh-keygen -Y sign`, which git
  runs for a signed commit). The namespace is the requester's word.
- **Unverified**, for anything else. It is asked for every time: the dialog
  offers no days for it, and the engine refuses a standing rule for it
  whatever an answer says (`Target::may_stand`).

The baseline lets the client ask, for one signature per yes. **Allow for N
days** writes a standing rule for this client, this item and this exact
target, local to the device like every rule: this signing key, and this user
at this host key, or this namespace. A rule covers neither another host key
under the same name nor another key later put in the same item. Mode `sign` belongs to this
client alone: the engine refuses it to any other client, and refuses this
client any other mode. A connection bound for forwarding (a bind with the
forwarding flag set) gets no signature. Rate limits, the consent slot, the
epoch and the audit rows are the ones every grant has. The SSH agent's
switch is held with the other two in the session's access state and read
under the locks a grant is decided and settled under: off, the engine
refuses the client whatever rule stands, and a change of it bumps the epoch
and settles a dialog on screen as a no. A row's actor is the client, its
item the key, and its target `user@host (host key
fingerprint)`, `namespace <name>` or `unverified`.

**The signature is made under the session lock, after the yes.** The item is
read again, and its key opened with no lock held: a key under a passphrase
takes a key derivation to open, and the session lock is what locking the
vault waits on. Then, under the lock, the key signs only if it is still the
session the request began in, the switch is still on as that session holds
it, and the item still holds the very key that was opened. A key replaced in
its item while the dialog was up or while it was being opened, a lock, or a
lockbox switch signs nothing.

**What it does not defend against.**

- **Any program running as the user can ask.** A standing rule removes the
  dialog for every one of them: a rule for a host lets any program sign in
  there with that key, and a rule for the `git` namespace lets any program
  sign any commit or tag as the user, without asking.
- **A host is called what `known_hosts` says.** A key accepted there on
  first use for the wrong server is called by the right one's name, and any
  program running as the user can write a name into that file. The dialog
  gives the host key's fingerprint under the name, and a rule is for the
  key, so a renamed key rides no existing rule; a first ask under a false
  name is still the person's to catch. A hashed entry shows only a
  fingerprint.
- **A session is bound on the client's word.** The agent checks that the host
  key signed the session id, not that the session was made with that host. A
  program holding the private half of a host key the user has a rule for
  could bind another server's session under it and, with the plain
  `publickey` method, get a signature that server accepts for the same user
  and key. OpenSSH's own agent has the same limit for destination
  constraints. The host-bound method (`publickey-hostbound-v00@openssh.com`)
  signs the host key into the request and closes it where both ends speak
  it.
- **An unverified signature could be for anything.** A client that does not
  bind its session (an older OpenSSH, another client), a server whose host key
  is RSA (which this build cannot verify), and data in no known form all ask
  as unverified. The dialog says it cannot tell; the person decides blind.
- **One client for every program.** Its rate limits are shared, so a program
  refused three times in a row cools signing down for all of them for the
  cool-down's length.
- **Windows pipe names are public.** OpenSSH for Windows does not check who
  owns the pipe it opens. A pipe of that name another local user created
  first would receive the user's agent requests, and Rowel could not listen.
- **The `used` row is written before the signature is made.** A signature
  that then fails still reads as used.

### The audit log

Every decision and every use is a row in the lockbox's `audit` table
(`rowel_broker::audit`), inside the same SQLCipher file as the items.

**Events.** `requested`, `granted`, `denied`, `used`, `exposed`, `ended` and
`revoked` for grants; `minted` for an access token a `token` grant got from
the item's token URL, naming the host and whether the refresh token was
rotated, never either token; `associated` and `revoked_client` for clients;
`rule_added` and `rule_removed` for standing rules; `rate_limited`; and
`pruned_through`.

**The log fails closed.** A release (a grant going active; a login, code,
value, minted token or passkey assertion served under one; a standing rule written; a key
a Rowel Server unwraps) happens only once its row is written, in the same
locked section as the decision. A row that will not write refuses the
release with `AuditUnavailable` (47). For an event that only restricts (a
refusal, an end, a revocation, an exposure, a rule removed, a rate limit),
a failed write is logged and the restriction still takes effect.

**What a row holds.** The actor's kind and name, the agent's run id, the
grant, the item id, the target, the mode, the approval and a small detail
object. It never holds a secret value, a TOTP code, passkey material or a
URL's query.

- The target is the page reduced to scheme, host and path, or the command
  line whole, as the dialog showed it; for an SSH signature, `user@host`,
  `namespace <name>` or `unverified`.
- A page's or request's target loses the user name before its host.
- A command line longer than a request may name (which only a refused
  request or an older rule can carry) is cut at 2,000 characters and ends in
  `…`.
- Every other text field is cut to 2,048 characters
  (`audit::FIELD_MAX_CHARS`), and a detail object over 2 KiB is refused.

**The chain.** Rows are insert-only and hash-chained per writer. `hash` is
SHA-256 over the writer's previous hash and the row's canonical JSON, with
zeros before the first row, and a writer never writes two rows at one `seq`.

- **The writer is the install's own id** (`storage::install_id`, minted once
  into an owner-only file beside the vault). It is not the lockbox id, which
  is "default" on every install and would collide after a sync or a restore.
  Two devices' rows therefore sit side by side.
- **`rowel serve`** runs on a copy of a device's data directory and writes
  under an id of its own (`serve_writer_id`), so the broker and the device
  it was copied from never extend one chain.

**Sync.** Rows travel in the pack and merge as a union of rows, a row being
its whole contents and not its stored `hash`. They are never
last-writer-wins and never tombstoned, so devices converge on the union and
no device removes another's rows through sync.

- A copy altered behind an unchanged `hash` is kept beside the original on
  every device, and verification names it as altered everywhere.
- A forked chain (two rows at one writer's `seq`, as when an app folder
  copied to a second machine carries its install id) is kept whole on every
  device, so verification names the fork at the same `seq` everywhere.
- The pack's digest includes audit rows, so a device whose only change is
  new rows still pushes, and a restore from a pack carries the history.

**Retention.** 365 days. At sync time a device reclaims every writer's
leading run of rows older than that, never past a younger row, so one row
with an old stamp cannot take the history below it. In its own chain it
writes a `pruned_through` row naming the cutoff `seq`, so the chain stays
verifiable from there.

**What the user sees.** Settings › Health › Agent activity shows:

- the last seven days of `used` and `exposed` events;
- `denied` events in a list of their own, read and capped separately, so
  refusals, which a client can cause as often as it asks, never push a use
  out of view;
- standing rules older than 30 days, and agents not seen in 90 days;
- **Verify the log**, which walks every writer's chain in `seq` order and
  names the first break: a missing row, two rows with the same number, a row
  that does not follow the one before it, or a row that was altered.

**Limit.** The chain carries no signature. Whoever holds the lockbox key can
rewrite a writer's chain whole and recompute it. A log inside the lockbox
cannot detect that.

### The headless broker

`rowel serve` (`src-tauri/crates/serve`, linked by the command line) is the
same engine, policy, floors, rate limits and audit chain run without the
app, over a device-held lockbox the operator copied to a machine with no
desktop. It is unlocked from the terminal or from a key file. Details are in
[serve.md](./serve.md). Three things differ from the app.

- **The person is a terminal.** An association or a grant the rules do not
  settle waits for `rowel approve` on the same machine, over an owner-only
  control socket beside the broker's. On Windows that is a named pipe
  created and checked as the broker's is. Whoever can answer is already the
  user the broker runs as. A step-up ask has no biometrics and takes the
  master password, derived through the lockbox's KDF sidecar and compared in
  constant time.
- **Unattended means a standing `auto` rule in the config file.** It serves
  what it names while the broker is unlocked and nobody is present. The
  broker's memory then holds the lockbox key for as long as it is unlocked,
  which the idle lock and `SIGTERM` end.
- **The key file is the vault's key material.** It opens the lockbox to
  whoever reads it. It belongs outside the data directory, readable by the
  service user alone: a systemd credential, or a descriptor a wrapper hands
  the process.

**Over the WebSocket** the sealed channel is unchanged inside TLS. Between
the CLI on `wss://` and a broker serving `listen.tls` the key exchange is
X25519MLKEM768, X25519 combined with ML-KEM-768. Either end falls back to
X25519 alone with an older CLI or broker, which does not offer it. A reverse
proxy that terminates TLS in front of the broker settles the exchange with
the CLI itself, the hybrid or a classical group as it is configured, and its
hop to the broker is a connection of its own. A client
is let in only through an answered association, never by reaching the port.
What a stranger at the port can cost is bounded: a ceiling on open
connections, a handshake deadline, the frame cap on a message, and a short
request queue per connection that stops the reader when full. A flood
occupies connections and nothing more.

**One broker per data directory.** The app and `rowel serve` take the same
exclusive lock on it before binding anything. Neither can unlink the other's
live socket, and no two brokers write one lockbox under one install id.

### Residual risks with agents

- **Same-user local processes.** A process running as the same OS user can
  read the extension's association key from the browser profile, or the
  command line's keys from where they are stored, and use them. Only the
  macOS keychain prompts on a foreign read. None of what follows bounds the
  stolen key of an extension that is not marked as an agent's: it gets logins
  by URL with no grant and no dialog
  ([The browser extension](#what-it-does-not-defend-against)). For the other
  keys, grants, approval modes, the floors, full-command-line targets and the
  rate limits bound what a stolen key gets; they do not remove it. A stolen
  *agent* key gets the right to ask. A stolen *sidecar* key plus a live grant
  id gets what that grant covers, for its lifetime. Stolen is the only way to one: no dialog makes a
  sidecar, and the app enrols only a key its own tool minted, so on macOS
  an agent gets the raw value of a grant only past the keychain's prompt.
  On Windows and Linux the store hands the tool's private key to any program
  of the user's, an agent with a shell included, and there the sidecar's
  separation from the agent is not a boundary. Telling the tool from another
  program by its code signature at the socket would be one, and is not done. A standing rule removes the dialog for what it
  names, which is why a rule names one client, one item and one place, and
  expires.
- **The logged-in session.** After a fill, the agent's browser holds the
  site's cookies. Session end deletes them with the grant, but an agent that
  controls the browser through the devtools protocol can read them during
  the grant. A site that issues long-lived tokens elsewhere is out of reach,
  and on Safari the deletion does not run.
- **The child process in `env` mode.** It holds the value and can print,
  store or send it. Policy floors the mode to `ask`, a standing rule names
  the full command line, folder and program, and the redactor is a second
  net. This is the weakest mode. It exists for tools that accept a key no
  other way.
- **What a pinned command loads.** The pin covers the program and the files
  its line names, and an agent that can write to the workspace can change
  the rest. That includes a module a script imports, the `package.json`
  script behind `npm run`, a `Makefile`, a folder given as an argument, a
  name an interpreter completes (`node deploy` for `deploy.js`), and a
  script named inside another argument (`sh -c './deploy.sh'`). It also
  includes any program the command starts in turn, such as the `node` in
  `env node deploy.js` or one a script calls by name. That one is found on
  the agent's `PATH`, so a false `node` there still receives the value. Only
  the `#!` line of the command's own program is followed, one step, and only `env`
  under its own name, or a link to it, is known to look on the `PATH`: a
  copy of `env` under another name, or any other interpreter that starts a
  second program by name, is pinned itself and what it starts is not.
- **The environment a command starts in.** The child inherits what the agent
  gave `rowel run`. `NODE_OPTIONS`, `BASH_ENV`, `PYTHONPATH`, `LD_PRELOAD`,
  `DYLD_INSERT_LIBRARIES` and their like make an unchanged program run other
  code. Nothing is measured or removed, and the dialog says the environment
  is not checked.
- **Between the measurement and the run.** The files are read, the value is
  resolved, and then the system opens the program again. An agent that
  replaces a file inside those milliseconds is not caught.
- **The redactor.** It catches the value as is and in the encodings listed
  above. A value transformed any other way passes. Values shorter than six
  bytes are never matched, since a needle that short would redact ordinary
  text.
- **Guesses at a granted value.** The redactor says whether a text holds the
  value, and `rowel redact` runs it over text the agent wrote. One invocation
  tests a whole wordlist, so a value of six bytes or more that can be
  enumerated is recovered: a numeric PIN, a dictionary password in an env
  item, a six-digit one-time code while it is current. A generated API key is
  out of reach of guessing. The lag also shows the length of the value's
  longest encoded form. It takes an active `env`, `header` or `token` grant
  (under `token` what is tested is the minted access token, never the refresh
  token), named with the place it was given for. An `env` grant good for one
  run allows one invocation, if no run has claimed it; the others allow any
  number until they end, unless their rule caps the uses. `--http` resolves
  for a header, so a `body` grant releases nothing to it, and `fill`,
  `passkey` and `sign` grants release nothing to any sidecar. Each reference
  resolved is a `used` row naming the field and the place, the same row a
  `rowel run` or a proxied request leaves; the guesses are not in it.
  Counting uses would not help, since one is enough, and neither would
  removing the command alone: `rowel hook post` tells the agent whether an
  output it is given holds the value of a grant for the agent's run, and the
  proxy redacts whatever an approved host echoes.
- **The endpoint in `body` mode.** A value sent as data is the endpoint's.
  The person approves one endpoint, each time, having been told it may keep
  or pass the value on. That is the whole defence.
- **A header an API relays.** A `header` grant covers any request header,
  not one by name, since APIs take keys under many names (`Authorization`,
  `X-Api-Key`, `api-key`). An API that forwards request headers to a third
  party can pass a header's value on. That is a property of the host the
  person approved.
- **A minted access token.** It is a bearer credential at the API until it
  expires, whatever becomes of the grant, and Rowel does not revoke it. The
  token URL is the user's to enter and receives the refresh token, so a
  wrong one hands the key to whoever answers there; it must be public HTTPS.
  A provider that rotates refresh tokens has spent the old one by the time
  Rowel writes the new one, so a write that fails, or an item edited or a
  vault locked during the exchange, leaves the item holding a dead key. So
  does an edit of the item opened before a rotation and saved after it: the
  editor saves the whole item, the key it was opened with included.
- **A server that reads a request its own way.** A path pattern is held to
  the path as sent. Dot segments are refused in every common spelling, but a
  server can still act on another path than the one it was sent: one that
  cuts the decoded path at `%3F`, `%23` or `%00` drops what a pattern with
  text after its `*` (`/v1/*/public`) was meant to require, one that takes
  overlong UTF-8 (`%c0%ae`) or `%u002e` for a dot walks up, and one that
  honours `X-Original-URL` or `X-HTTP-Method-Override` takes the path or the
  method from a header the agent wrote. None of these is refused: `%3F` and
  `%23` occur in real names (`C%23`), and the rest are quirks of one server.
- **An older `rowel proxy`.** A proxy built before `body` mode names every
  resolve as a header's and is not held to the place. The command line ships
  with the app (on macOS and Linux, as a link to its binary), so the two are
  updated together.
- **Vision.** A screenshot taken after a fill can show an autofilled
  username or a password field's dots, and a page that renders a secret as
  pixels passes the exposure check. An agent that uses vision should submit
  before its next capture.
- **The broker's memory.** The unlocked app holds the lockbox key, and so
  does an unlocked `rowel serve` for as long as it runs. A key file holds it
  on disk. The idle lock, `SIGTERM` and `rowel admin lock` bound the first.
  File permissions and a service manager's credential handling bound the
  second.

### Org lockboxes

The app can sign in to a company's Rowel Server, hold the org lockboxes the
server hands its member, and answer the approvals the server routes to them
(`org/`, `commands/org.rs`,
[agents.md](./agents.md#org-lockboxes-and-a-rowel-server)).

**The server can open an org lockbox.** Its master key is not derived from
the master password. The server minted it, holds a copy wrapped under its
own root key, and hands each enrolled device a copy sealed to that device's
enrollment key. The UI says so when one is added.

**An org lockbox fills only while it is open.** It never answers a person's
autofill beside another lockbox, in the browser or on iOS, whatever its
switch says, and the extensions it let in admit nobody beside it
(`Workspace::fills_beside_open`). Its settings offer no fill switch.

**A recorded copy stays sealed when X25519 falls.** A device's enrollment key
is two keys, X25519 and ML-KEM-768, and a box sealed to it is a `crypto_box`
sealed box to the first around an ML-KEM-768 box to the second
([server-api.md](./server-api.md#boxes-sealed-to-a-device)). Opening one
takes both secrets, so traffic kept today is not read once X25519 can be
broken. What that does and does not cover:

- The server seals to the ML-KEM key an enrollment proved, by a challenge
  that took both secrets to answer, and never to one a request names. A
  stolen session, without the device's secrets, cannot have a master sealed
  to a key of its own to open once X25519 falls.
- The fingerprint people compare covers the X25519 key alone, which is the
  device's identity. Whoever can break X25519 while an enrollment happens,
  and holds a member session, can enroll as that device with an ML-KEM key
  of their own. That is a forgery at the time, not a recording read later,
  and is out of scope.

**On the device.**

- The unwrapped master key is one more non-primary lockbox key: in the ring
  and in a sidecar sealed under the app key, with the server's
  `KdfParams::External` descriptor as the KDF sidecar. The lockbox opens
  with the primary and never with a typed password, and a master-password
  change reseals its sidecar and nothing else.
- The enrollment key, its two halves in two files (`enrollment.key.sealed`
  for X25519, `enrollment-pq.key.sealed` for the ML-KEM-768 seed), and the
  member session (`servers.sealed`) are sealed under the app key, resealed
  on a password change, and set aside as stale when a primary unlock no
  longer opens them, each file on its own. None exists in the clear without
  an unlocked vault.

**A stolen member session alone gets:**

- the device list and the lockbox list, without any wrapped master key;
- the ability to enroll a new device, which is pending until an already
  approved device or an admin approves it after comparing fingerprints;
- the approvals, which it could read and answer in the member's name for
  the session's lifetime. The session is short-lived and refreshed for that
  reason, and a step-up ask still takes the person's biometrics or password
  on the device.

It gets no lockbox key and no pack a device could open.

**Rotation.** The server's new master key is applied through the same
procedure as a password change (the old epoch is retired, so older packs
still open), on each device at its next sync or on demand. A device the
server revokes is handed no new master key and keeps only the copy it has,
which the next rotation leaves behind.

### The Rowel Server

The server is a separate product. This repository holds its clients and the
API they speak ([server-api.md](./server-api.md)), not its code. This
section states the server's design as a client relies on it. Nothing here
is enforced by code in this repository.

The server is one process and one data directory, holding a company's org
lockboxes as SQLCipher files and a metadata database beside them. It can
read every org lockbox, since it holds each master key wrapped under its
root key (a 32-byte key file, derived per tenant with HKDF, AES-GCM with the
lockbox id as associated data). It never sees a member's personal lockboxes:
that part the device enforces, by never making a server the account of a
lockbox whose key a password derives (see [Cloud sync](#cloud-sync)).

- **Keys at rest and in memory.** A master key is unwrapped on first use and
  recorded as a `key_unwrapped` row. An unwrap whose row will not write is
  dropped and the request refused. The key is wiped after ten idle minutes,
  on a freeze and on `SIGTERM`. The root key file is the whole of the
  escrow: whoever reads it and the data directory reads every org lockbox,
  so it belongs apart from the data directory, owner-only, and backed up
  separately. A compromised server host is the compromised-OS case for a
  company's org lockboxes.
- **Agents prove who they are.** An agent associates only with a workload
  token (GitHub Actions OIDC, or a token file) verified against the issuer's
  keys. The token's audience is bound to the SHA-256 of the channel's
  session key, so a token taken from one connection fails on every other. A
  platform that cannot set the audience falls back to a challenge nonce and
  a ten-minute lifetime cap. A `jti` replay record is kept for every token.
  The claims must match an admin's trust policy, which names the agent
  definition and the one client kind it admits. There is no dialog to fall
  back on. A sidecar proves its own identity, and its separation from the
  agent is only as strong as the platform's identities: an agent and a
  sidecar in one CI job share one token issuer and claims.
- **Members and devices.** Members sign in through the company's identity
  provider, which the server fronts as the app's OAuth server. A verified
  email is required. A device is handed a lockbox master key, sealed to its
  enrollment key, only once another device of the member's or an admin has
  approved it. Revoking a device withdraws its sealed master keys and ends
  its sessions. Access tokens are stored only as hashes. A refresh token is
  single-use, and a reused one ends the session.
- **Decisions.** The server runs the app's grant engine over the lockbox's
  rules and the tenant's. An ask waits for an approver's answer from an
  approved device, the first answer wins, and at its deadline it becomes a
  denial. No passkey is signed and no form filled from a server-held
  lockbox. Every decision is a chained row inside the lockbox and in the
  server's export.
- **Sync.** A device's push is opened and merged, never stored as sent, and
  only under the lockbox's current key descriptor. Every server-side write
  moves the revision, so a device's compare-and-swap catches up before it
  overwrites anything.
- **Transport.** Plain HTTP only to a loopback address. Otherwise TLS, from
  the server's own PEM files or a reverse proxy in front of it.

## iOS AutoFill

### What iOS is given

The app hands iOS the names of its accounts so QuickType can suggest them
(`credential_identities.rs`), from the open lockbox and from every lockbox
that fills beside it ([One master password for every lockbox](#one-master-password-for-every-lockbox)):

- for each login with a password and a username (or, lacking one, an
  email): that name under the domain of each of its websites under the
  site rule, and none for a website under exact or never;
- for each passkey: its rpId, user name, credential id and user handle.

Each carries a record id, `<lockbox id>/<item id>`, which names the lockbox
the item is in. No password, no private key and nothing sealed is handed
over. The names stay with iOS while the vault is locked. Tapping a
suggestion is what makes the AutoFill extension ask for the unlock. To read
the rules, which are sealed, the app unseals every login when it publishes,
after letting go of the session lock, and keeps nothing but the names. The
other lockboxes are opened for it under the run claim, as a move between
lockboxes opens one; when a sync run keeps the claim for longer than a move
would wait, nothing is published and iOS keeps the names it had. The whole
list is replaced on every publish, at every unlock among other times, so an
install updated to this publishes the other lockboxes' names at its first
unlock; turning a lockbox's switch off, or moving an item to another
lockbox, publishes again.

Which pages a suggestion appears on is iOS's decision, made against the
domain it was published under; a tap then names that domain, not the page.
So the extension cannot hold a suggestion to the page's scheme or port: if
iOS shows one on an `http://` page for a login saved for `https://`, a tap
fills it there. Over hosts, a domain has the site rule's reach and no
narrower, so only a website under the site rule is published. An `exact`
website has no suggestion: one would be shown on a page iOS matches to its
domain, such as a subdomain, and filled there. It is filled from the
sheet's own list, where iOS names the page and the extension holds `exact`
to the host.

### The shared container

The extension is a separate process with its own sandbox. So that it can
open the same vault, the data directory is in the App Group container
(`group.app.rowel.mobile`), not the app's own sandbox.

- **Migration.** An install that kept its data in the app's sandbox has it
  moved once, entry by entry. Tauri's log directory is not part of the vault
  and stays behind. A move that cannot finish is undone, and the app runs
  from the old directory until a launch that can complete it.
- **An existing vault in the container is not overwritten.** It is renamed
  in one step to `<data dir>.stale-<time>` beside where it was, never
  deleted, and put back if the move that follows fails. The app's own
  directory, the one its biometric key opens, then moves in.
- **The keychain item.** The biometric-gated key is stored under the group's
  keychain access group, which only the app and its extension are entitled
  to read. Its biometric access control is the same as on macOS.

### Background connections

iOS ends a process that is suspended while it holds a lock on a file in a
shared container (`0xdead10cc`), and an idle WAL connection holds one on the
database's `-shm` file. While the app is in the background, the session
therefore keeps no connection to the vault between uses. The one it held is
closed as the app leaves the foreground, and each use until it returns opens
and closes its own (`Session::set_background`, `SqliteStore::park`). The key
stays in memory as in the foreground. The vault is as unlocked as it was,
and the auto-lock is what ends that.

A connection the session does not hold cannot be parked: the store while a
password change or a new lockbox has it out, and a lockbox's database open
beside the session (a search across lockboxes, a move or copy into another
lockbox and that lockbox's sync, the connection a sync snapshots the vault
through). The app asks iOS
for background time and holds it until the store is back and the run claim,
which every such database is opened under and closed before, is free
(`background.rs`). iOS bounds that time. Work that outlasts it is suspended
with its connection open, as before.

### The extension

The extension (`app.rowel.mobile.autofill`: Swift for the sheet, and the
`rowel-autofill` crate over `rowel_core` for the vault) reaches two things:
the lockboxes' databases in the shared container — the active lockbox's,
and every other's that fills beside it — and the keychain item.

- **Nothing opens before Face ID or Touch ID.** The item's access control
  requires it. The extension then opens the active lockbox with the app key
  the app's own biometric unlock uses, and after it every other lockbox the
  registry has fill beside it (`Workspace::fills_beside_open`: its switch on,
  not an org lockbox): the primary with the app key itself, any other
  through its key sealed under the app key. One that does not open is left
  out; the sheet's list, a fill and a passkey sign-in cover the rest, the
  active lockbox's first, and a row from another lockbox is shown with its
  name.
- **What stays closed.** A lockbox not yet sealed under the app key (one
  never opened on this device, or still waiting to be moved onto the master
  password), one whose fill switch is off while it is not the active one,
  and an org lockbox while it is not the active one. On a device with
  biometric unlock off, the extension gets nothing.
- **No master-password re-entry.** The extension has no password field, so
  the interval after which the app's biometric unlock asks for the master
  password does not apply to it (see [Biometric unlock](#biometric-unlock)).
  It opens with the biometric item whatever the record says.
- **Writes.** It never creates a vault, and writes to one only to keep a
  passkey it registered, which goes to the active lockbox, and to keep the
  counter of an imported passkey that signs and keeps one, in the lockbox
  that passkey is in. While an interrupted password change awaits its
  rollback, which the recovery snapshot beside a lockbox's database
  indicates, it opens nothing of that lockbox: nothing at all when it is
  the active one.
- **What it shows.** Names only: title, user name, site. As passwords, only
  logins that have one to fill. For a site iOS names, the rows whose
  plaintext hosts may be that site's are unsealed to read their websites and
  rules; only a row's name leaves it. A password is handed to iOS for the
  one row the user picks, and not kept.
- **Which logins a site gets.** The browser extension's rule
  ([What an extension can reach](#what-an-extension-can-reach)), on the
  sealed websites. Under site, the host or a subdomain; under exact, the
  host itself; under never, nothing. Where iOS names a page by its URL,
  scheme and port count as they do on the desktop (`host::login_matches`):
  an `http://` page is not offered a login saved for `https://`. Where it
  gives a bare domain, an app's associated domain or the one a suggestion
  was published under, there is no scheme or port to check and the host
  alone decides (`host::login_matches_host`).
- **A suggestion is not a grant.** Every fill names the sites iOS is filling
  for, and the vault decides by the same rule the list uses, in the lockbox
  the record names. A suggestion iOS still shows for a login since deleted,
  moved off that site, set never to be filled there, or in a lockbox that
  no longer fills beside the active one, is refused.

### Passkeys on iOS

Passkeys are served on iOS 17 and later by the authenticator the desktop
browser host uses (`rowel_core::passkey`).

- **iOS is the WebAuthn client.** It checks the relying party against the
  calling app or page, writes the client data and hands the extension only
  its hash. The extension signs what the OS hands it and has no origin of
  its own to get wrong.
- **User verification** is the Face ID unlock.
- **Consent** is the sheet: for a sign-in, the account tapped in the list or
  the QuickType suggestion (which names one passkey); for a registration, an
  explicit "Save Passkey" naming the site and the account.
- **Which lockbox.** A sign-in is offered the passkeys of the active lockbox
  and of every lockbox open beside it, each named by its lockbox when not
  the active one, and signs in the lockbox the account is in. With no
  account named, the site must leave exactly one across them all.
- A passkey registered in the extension is stored in the active lockbox at
  once. It reaches QuickType the next time the app runs and publishes its
  identities. Until then the sheet's list offers it.

## Android

The Android app is in the source tree (`src-tauri/gen/android`) and built in
CI as a debug APK. It is not released. This section records what the code
does on Android. Everything outside this section describes the released
platforms.

- **Picked files** (`picked.rs`). The picker answers with a `content://`
  document, not a path. `pick_file` copies the document into the app's
  private cache directory (`picked/`, internal storage no other app can
  read), under the last path component of the name its provider gives, up to
  the 256 MiB backup cap. That copy is the path granted and read. A pick
  answered after its session ended is not copied.
- **Camera photos.** The webview has the camera app write the photo into the
  app's external Pictures folder (`JPEG_*.jpg`, reachable over USB) and does
  not remove it.
- **Cleanup.** Picked copies and camera photos are removed at startup and
  whenever a session opens or ends. Until then they are on disk unencrypted,
  as the picked original is.
- **Screen capture.** The window is flagged `FLAG_SECURE` (`MainActivity.kt`),
  the lock screen included. The system blocks screenshots and recordings of
  it, keeps it off non-secure displays such as a cast, and shows a blank
  recents thumbnail. No setting allows screenshots.
- **Backups.** None of the app's data is backed up to Google's cloud or
  copied in a device-to-device transfer. `android:allowBackup="false"` turns
  both off on Android 11 and earlier and cloud backup off on 12 and later.
  `android:dataExtractionRules` (`res/xml/data_extraction_rules.xml`)
  excludes every storage domain from both on 12 and later. The vault reaches
  a new phone through the user's own sync.

**Clipboard** (`SecretClipboardPlugin.kt`). A copy is written with two flags
on the clip's description: the system's sensitive flag
(`android.content.extra.IS_SENSITIVE`), which keeps the text out of the
preview Android 13 and later show after a copy, and a mark of Rowel's own.

- The clear compares by that mark, not by the text, because reading back a
  clip another app wrote raises Android 12's paste notice.
- It can compare only while the app has focus. Since Android 10 an app
  without focus cannot read the clipboard, though it can still write it.
- A clear that falls due while the app is in the background, which is the
  usual case, clears without looking. A value the user copied in another app
  after the secret is wiped with it. With the app in front, a clip without
  the mark is left alone (`android_should_clear`).
- The deadline is a timer in the app's process, counted in time the device
  is awake. A clear due while Android has the process frozen happens when it
  next runs. One in a process that was killed never happens.
- The clear is sent through the app's activity, which Back closes on Android
  11 and earlier, so a deadline after leaving the app that way is not met.
- Android 13 and later clear the clipboard themselves an hour after a copy,
  which bounds all of the above. Android 12 and earlier have no such bound.

**Biometric unlock** (`GateMode::KeystoreKey`, `BiometricKey.kt`). The key
material is sealed with AES-256-GCM under an AES key generated inside the
Android Keystore, which never releases it.

- The Keystore key requires user authentication for every use, by a strong
  (Class 3) biometric only. The device credential is not accepted.
- Android destroys it when a biometric is enrolled, the last one is removed,
  or the screen lock is turned off. A destroyed key reads as a missing
  enrollment.
- It is used only through `BiometricPrompt` with the cipher as its
  `CryptoObject`, so the Keystore refuses to encrypt or decrypt without a
  fresh prompt. Enrolling prompts too.
- Only the IV and the ciphertext with its tag are written, to a file in the
  app's no-backup directory (`noBackupFilesDir`).
- The key material crosses Tauri's plugin bridge as base64 in JSON, at
  enrollment and at every biometric unlock. The Rust copies this code owns
  are `Zeroizing`. The bridge makes copies it does not scrub: a
  `serde_json::Value` and its serialized text, and on the JVM side the
  request and response strings and the base64 string of the key. JVM strings
  are immutable, so the key material can stay in the app's heap until it is
  collected and the memory reused. The decoded key bytes on the JVM side are
  overwritten after use.
- Whether the Keystore key is held in a TEE, in StrongBox, or in software is
  the device's choice. The code does not request StrongBox.

## Quantum-vulnerable cryptography

A quantum computer that can run Shor's algorithm at scale breaks X25519,
Ed25519, ECDSA and RSA. That is two separate risks:

- **Recorded now, read later.** Traffic or a file kept today and decrypted
  once such a computer exists. A key exchange, or a box sealed to a public
  key, is exposed to it. A key that never passed through one is not.
- **Forged at the time.** A signature made, or a party impersonated, while a
  check runs. That takes a working computer at that moment. A signature that
  only proves who made it hides nothing, so breaking its scheme later opens
  nothing recorded.

The known quantum attack on symmetric cryptography is Grover's search, which
leaves a 256-bit key 128 bits of work. Every key Rowel makes for its own
encryption is 256 bits.

| Protection | Public-key cryptography | Note |
| --- | --- | --- |
| The vault at rest: SQLCipher, the item and field seals, everything sealed under the app key | None: AES-256 and AES-256-GCM under keys from Argon2id and HKDF-SHA256 (PBKDF2 for legacy files) | [What sits on disk](#what-sits-on-disk), [Key derivation](#key-derivation) |
| Packs (cloud sync, nearby sync, `.rowel` backups, with the attachments in them) and the deletion marker | None: a SQLCipher snapshot, or AES-256-GCM, under the lockbox key | A stolen copy is bounded as in [Offline guessing](#offline-guessing) |
| A share | None: AES-256-GCM under a random key carried in the link | The link is as safe as the channel the sender used ([Sharing a secret](#sharing-a-secret)) |
| TOTP codes | None: HMAC under the site's secret | |
| Which nearby device holds a lockbox | None: HMAC-SHA256 proofs under subkeys of the lockbox key, bound to the session | [How it works](#how-it-works) |
| The TLS key exchange, on every connection Rowel's code makes or accepts | Hybrid: X25519MLKEM768 (X25519 with ML-KEM-768), offered first | With a peer that does not offer it, the exchange is classical |
| An org lockbox master, sealed to a device | Hybrid: an X25519 sealed box around an ML-KEM-768 box | Opening it takes both of the device's secrets ([Org lockboxes](#org-lockboxes)) |
| The update signature | Classical: minisign, Ed25519 | The one scheme Tauri's updater verifies |
| Passkeys | Classical: ES256 (ECDSA P-256) | The one algorithm the authenticator implements (`passkey/key.rs`), which relying parties accept |
| Generated SSH keys | Classical: Ed25519 | A stored key is whatever type the user saved. Rowel signs nothing with them |
| The sealed channel to the browser extension and to agents | Classical: NaCl box (X25519) | KeePassXC-Browser's protocol. On one machine, or inside TLS over `wss://` |
| Who a server, a peer or a CI job is | Classical: CA-issued certificates for HTTPS and `wss://`, a self-signed Ed25519 certificate for nearby sync, the issuer's signature on a workload token | The hybrid covers the key exchange, not who the peer is |
| An org device's identity: its listed key and its fingerprint | Classical: the X25519 enrollment key alone | An enrollment names its own ML-KEM key, so that key does not say which device it is ([Org lockboxes](#org-lockboxes)) |
| Biometric unlock on Windows | Classical: RSA, the Windows Hello key | The item is sealed under a key derived from that key's signature over a fixed message ([Biometric unlock](#biometric-unlock)) |

**What a recording yields.** To someone who records traffic or copies a file,
and later has the computer:

- A TLS connection that settled on X25519MLKEM768 stays closed unless
  ML-KEM-768 falls as well. One that fell back is as strong as its classical
  exchange: with an older Rowel ([How it works](#how-it-works)), behind a
  reverse proxy that does not offer the hybrid
  ([The headless broker](#the-headless-broker)), or with a server that does
  not. Google, Dropbox, GitHub and a company's Rowel Server each choose for
  themselves. iCloud's connection is the OS's, and the OAuth consent page and
  the extension's `/.well-known/webauthn` request are the browser's.
- A pack inside a broken channel is the ciphertext a cloud account holds, and
  no more.
- Nearby sync gives up what TLS hides: device ids, lockbox key ids, and
  lockbox names in the revisions. No lockbox key, and no proof that verifies
  on another session.
- Over `wss://` the sealed channel inside is X25519 as well. A session whose
  TLS fell back is open to that one break: the client keys presented in it
  and any value released to a sidecar over it.
- An org master stays sealed whatever the TLS around it settled on: its box
  takes ML-KEM-768 as well.
- The Windows biometric item, copied with the Hello key's public half, opens:
  the break lets anyone compute the signature its key is derived from.

**What takes a live break.** The other classical rows matter only to a forger
with a working computer at the time. It could sign an update the app accepts,
sign in as the user at a site whose passkey public key it has, or pose as a
server. With a member session it could enroll under an approved org device's
key and be handed that device's masters. Posing as a nearby device gets it no
lockbox it does not hold the key to.

## What Rowel does not defend against

- **A compromised operating system.** An attacker with local root or
  administrator rights can read process memory while the vault is unlocked.
  Code running as the user (malware, a malicious app with the same
  privileges) can tamper with the binary or inject into the webview, and
  can read that memory wherever the
  [process hardening](#process-hardening) does not hold. Rowel cannot
  protect secrets from the platform it runs on. Every "same-user process"
  residual in this document is this case.
- **Keyloggers and screen capture.** The master password as typed and any
  revealed secret as displayed can be captured. Keeping the window out of
  screen captures is a request to the system, which Windows honours for its
  capture APIs and recent macOS often does not; Linux has no such request
  ([Screen capture](#screen-capture)).
- **A coerced or observed unlock.** If the user is compelled to unlock, the
  vault opens. Biometric unlock trades some resistance here for convenience:
  anyone who can pass the OS biometric gate on that device can unlock.
- **A known master password.** Whoever knows it can decrypt the vault. There
  is no second factor on the encryption.
- **The clipboard window.** Copied secrets go to the system clipboard. Rowel
  marks them as concealed where the platform has a marker, and clears them
  after a timeout and, on desktop, on lock. Other apps can read the
  clipboard during that window. On iOS a lock does not clear the pasteboard,
  and the window is the expiry set at copy time: up to 24 hours when the
  timeout is "Never". On Linux there is no marker, so a clipboard manager
  may keep a copy that no clear reaches.
- **Physical memory attacks.** Cold-boot or DMA attacks against an unlocked
  session are out of scope, and so is key material the OS wrote to swap or
  a hibernation file while the vault was unlocked: Rowel locks only the
  desktop app's resident keys into RAM, not the copies made for one
  operation or a phone's keys ([In memory](#in-memory)).

### Offline guessing

The failed-unlock backoff is local state: a counter in a sidecar beside the
database. It limits guessing at this app's lock screen and nothing else.
Someone holding a copy of the database, or of a pack from a cloud account,
deletes the sidecar or never runs Rowel, and attacks the file directly. The
only bound is the KDF cost: one Argon2id derivation at `m=64 MiB, t=3, p=4`
per guess. The strength of the master password is what decides the outcome.

A master password is set at 12 characters or more, at the first run
(`setup_create`) and at a change (`change_master_password`): both commands
refuse a shorter one before doing anything else
(`commands::auth::require_new_password`, counting UTF-16 units as the webview
does). The webview also requires a zxcvbn score of at least 2 before it sends
one (`services/masterPassword.ts`). That half runs only in the webview. A
password that opens, proves or restores a vault is held to neither, so a
vault made under an earlier, shorter rule still opens.

### Rollback through a provider's revision history

Sync is a whole-state merge: a device pulls the pack, merges it and pushes
the union. Deletions travel as tombstones, and tombstones are reclaimed
after 90 days so that a lockbox does not grow without bound.

- **Resurrection.** Where a provider keeps earlier revisions of a file
  (Google Drive and Dropbox both keep some), anyone who can write to the
  account, its owner or someone who has taken it over, can restore a
  revision older than 90 days. Every device then merges the old pack. An
  item deleted more than 90 days ago has no tombstone left to refuse it, so
  it comes back everywhere, with any other state the old revision held.
  Within the 90 days the tombstone wins.
- **The deletion marker.** It carries no counter. A copy of a genuine sealed
  marker put back after the user re-uploaded the lockbox is honoured again.
  That stops sync and nothing more, and re-uploading clears it.
- **After a master-password change.** Old revisions stay sealed under the
  password they were written with. Changing a leaked password does not
  re-encrypt the provider's history, and anyone holding that password and
  the account can still read those revisions. Putting one back is refused by
  every device that has seen the account on the current password. A device
  that has not yet seen the change merges it and reseals it under the
  current password (see
  [A master-password change on a synced lockbox](#a-master-password-change-on-a-synced-lockbox)).
- **After a recovery kit is replaced or removed.** Old revisions hold the slot
  they were written with, and its code opens them. Devices that have followed
  refuse one put back. A device that does not hold the lockbox yet cannot
  tell it from the current copy
  ([What an ended code can still do](#what-an-ended-code-can-still-do)).

Rowel treats the cloud account as the user's own and does not defend against
its owner. The guard is strong authentication on that account, and deleting
again anything a rollback brings back.
