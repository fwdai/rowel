# Security Policy

Rowel is a local-first secrets manager for macOS, Windows, Linux and iOS. Your
vault lives on your own devices as encrypted SQLite databases (SQLCipher), with
each item's secrets sealed in an additional application-level AEAD layer. No
backend holds the lockboxes you make or their keys. Optional sync uploads only
ciphertext to your own Google Drive, Dropbox or iCloud. The one exception is an
org lockbox handed to you by a company's Rowel Server: that server stores it
and holds its key, by design.

## Supported Versions

Security fixes land in the latest released version. Older versions are not
patched; please update before reporting.

| Version            | Supported          |
| ------------------ | ------------------ |
| The latest release | :white_check_mark: |
| Anything older     | :x:                |

Swifty, the Electron app that Rowel replaced (`v0.6.13` and earlier), is end of
life: it gets no fixes and no updates. Move to Rowel, which reads Swifty's
`.swftx` backups. The old `swiftyapp` GitHub name is held by the maintainers, so
the links and update checks that still point at it cannot be taken over.

## Reporting a Vulnerability

**Please report privately. Do not open a public issue, PR, or discussion for a
security problem.**

Preferred channel — GitHub private security advisories:

1. Go to <https://github.com/fwdai/rowel/security/advisories/new>.
2. Describe the issue, the affected version and platform (macOS, Windows,
   Linux or iOS), and steps to reproduce. A proof of concept helps.
3. We triage from there and, if needed, invite you into the advisory thread.

If you cannot use GitHub advisories, email the maintainers at
`security@rowel.app`.

What to include:

- The affected version (see the About screen) and OS.
- A clear description of the impact and how to reproduce it.
- Any relevant logs, but redact your own vault contents and secrets.

## Response and Disclosure

- **Acknowledgement:** within 72 hours of a report.
- **Triage and initial assessment:** within 7 days, including a severity call and
  a rough remediation timeline.
- **Fix and release:** as fast as the severity warrants; critical issues are
  prioritized over other work.
- **Coordinated disclosure:** we ask that you give us a reasonable window
  (up to 90 days) to ship a fix before any public write-up. We are happy to
  coordinate timing and to credit you in the advisory unless you prefer to stay
  anonymous.

## Scope

In scope, on every released platform:

- the SQLCipher at-rest encryption and the per-item application AEAD layer;
- key derivation and the key's lifecycle, including the OS keychain and
  biometric integration;
- cloud sync (Google Drive, Dropbox, iCloud), nearby sync and sharing by link;
- backup, restore and import paths (`.rowel`, `.swftx`, other managers'
  exports);
- the Tauri command surface and capabilities, and the webview CSP;
- the browser extension in `extension/` and its native messaging host;
- the iOS AutoFill extension;
- the `rowel` command line tool and the agent broker (grants, the proxy, the
  audit log, `rowel serve`);
- the signed updater.

Out of scope: issues that require an already-compromised operating system,
physical access to an unlocked device, malware running with the user's
privileges, or social-engineering of the device owner. These are covered in
[`docs/threat-model.md`](docs/threat-model.md), which describes what Rowel does
and does not defend against.
