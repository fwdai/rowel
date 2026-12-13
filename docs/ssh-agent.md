# SSH agent

Rowel can be the SSH agent that `ssh` and `git` sign with. The keys are the
SSH items in your open lockbox, and every signature is a grant: you approve
it in Rowel's dialog, once or for a number of days, or a rule you wrote
covers it. The key never leaves Rowel; the program that asked gets back one
signature.

Desktop only (macOS, Linux and Windows).

## Turning it on

In Settings › Browser & agents › **SSH agent**, turn on **Sign with SSH keys
from the open lockbox**. It is off by default. It is a switch of its own: it
does not need the **Agents** switch, or **Agents can use items in this
lockbox** on the lockbox.

With it on, Rowel listens on a socket in its data directory, readable by you
alone: `ssh-agent.sock` beside the vault on macOS and Linux, a named pipe on
Windows. Settings shows its full path under the switch, with two lines to
copy. Rowel writes neither your `~/.ssh/config` nor your git config, and does
not set `SSH_AUTH_SOCK`: you paste the lines where they go.

Turning the switch off answers nothing from then on: a program connected
already is cut off at its next request, a dialog on screen closes as a no,
and a standing rule signs nothing while it is off.

Rowel is one broker per data directory. While `rowel serve` runs on the same
data directory, the app's SSH agent does not listen.

## Signing in with ssh

Add the line Settings shows at the top of `~/.ssh/config`:

```
IdentityAgent "/Users/you/Library/Application Support/app.rowel.desktop/ssh-agent.sock"
```

At the top it applies to every host. To use Rowel for some hosts only, put it
under their `Host` lines instead. `ssh` then lists Rowel's keys to the server
and asks Rowel for a signature when the server takes one.

The keys on offer are the open lockbox's SSH items whose private key is
Ed25519 or ECDSA (P-256, P-384 or P-521), each under its item's title. RSA
keys are not offered. A key protected by a passphrase is offered when its
item has a **Passphrase**; if that passphrase does not open the key, signing
with it fails without asking you anything. While Rowel is locked the agent
holds no keys, so `ssh` goes on as if it had none: unlock Rowel and try
again. After a lockbox switch it offers the keys of the lockbox now open.

## Signing git commits

git signs with SSH through `ssh-keygen`. Settings shows two commands to run:

```bash
git config --global gpg.format ssh
git config --global commit.gpgsign true
```

The third names the key, and is on the SSH item itself: its **Git signing**
row copies

```bash
git config --global user.signingkey 'key::ssh-ed25519 AAAA…'
```

`ssh-keygen` does not read `~/.ssh/config`. It finds an agent only through
the `SSH_AUTH_SOCK` environment variable, so git signs through Rowel only
where that names Rowel's socket, for example from your shell profile:

```bash
export SSH_AUTH_SOCK="$HOME/Library/Application Support/app.rowel.desktop/ssh-agent.sock"
```

With `SSH_AUTH_SOCK` set that way, `ssh` uses Rowel for every host too, in
place of any other agent, and the `IdentityAgent` line is not needed.

## The dialog

The dialog is the one every grant uses. Its title says what the signature is
for:

- **Sign in to github.com as git with Laptop key**: a sign-in to a server
  that proved to Rowel which host key it has (OpenSSH 8.9 and later send that
  proof). The host's name is the first plain name `~/.ssh/known_hosts` lists
  for that key, and the dialog gives the key's `SHA256:` fingerprint under
  it. A host listed only hashed, or not at all, is shown by the fingerprint
  alone. The name is a label: what you allow is the key.
- **Sign a git commit with Laptop key**: a signature in git's namespace, as
  `git commit -S` and `git tag -s` ask for. Another namespace reads
  **Sign for file with Laptop key**.
- **Sign with Laptop key**: anything else, such as a sign-in from a client
  that sent no proof of the server. Rowel cannot say what it is for, so it is
  asked for every time and never offered for days.

Under the title it names the program that asked, as
`SSH on this computer (ssh from git)`: the process and, on macOS and Linux,
the one that started it. That is what the program calls itself, not proof of
what it is.

- **Allow once**: one signature.
- **Allow for N days**: one signature now, and a rule: any program on this
  computer may sign with this key for exactly this sign-in (this user, at the
  host holding this host key) or this namespace, without asking, until then.
  The rule is for the two keys themselves, by fingerprint. Another server
  that `known_hosts` gives the same name is asked for again, and so is
  another key put in the same item.
- **Deny**: no signature; `ssh` tries its next key or gives up.

Rules and grants are listed in Settings › Browser & agents under **Rules**
and **Active grants**, with **Remove** and **End**, while the SSH agent's
switch or the Agents switch is on. Each signature is a row in Settings ›
Health › Agent activity naming the key, the host and user or the namespace,
the program, and whether you or a rule allowed it.

## What it does not do

- **No agent forwarding.** A connection forwarded from another machine
  (`ssh -A`) gets no signature.
- **No keys from elsewhere.** `ssh-add` cannot add, remove or lock keys; the
  keys are the open lockbox's SSH items.
- **No RSA, security keys or certificates.**
- **No PuTTY or Pageant.** On Windows it serves the OpenSSH client that ships
  with Windows.

What the agent exposes and what it does not defend against is in the threat
model's [SSH agent](./threat-model.md#the-ssh-agent) section.
