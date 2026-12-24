# The command line: `rowel-cli`

Rowel ships a small command line beside the app, `rowel-cli` (the crate is
`src-tauri/crates/cli`). It talks to the running app over the same socket and
sealed channel the browser extension uses, as two clients: an *agent* (`rowel
mcp`), which can ask for grants and nothing else, and a *sidecar* (`rowel run`,
`rowel redact`, `rowel hook post`), the one client that can resolve a secret
under a grant — into one command's environment, or out of a stream, never to
the agent. Settings › General › Command line tool puts it on your `PATH` as
`rowel` and shows its full path ([Installing](#installing)). Below, `rowel`
stands for whichever name you have.

## Installing

The app bundles the tool; **Install** in Settings › General › Command line
tool makes it `rowel`:

- **macOS, and Linux from a `.deb` or `.rpm`**: a symlink named `rowel` to
  the bundled `rowel-cli`, in `/usr/local/bin` when you can write there, else
  in `~/.local/bin` (made if missing). The link follows the app through an
  update. A `rowel` there that is not a link to a `rowel-cli` is left alone
  and the install refused. When the folder is not on the `PATH` a new
  terminal gets (on macOS `/etc/paths`, which lists `/usr/local/bin` but not
  `~/.local/bin`), the row says to add it.
- **Linux from an AppImage**: the bundled binary is inside the image's mount,
  which is gone when the app quits, so at every start the app copies it to
  `~/.local/share/app.rowel.desktop/bin/rowel-cli` (only when it changed),
  and the link points at that copy.
- **Windows**: the folder that holds the bundled `rowel-cli.exe` also holds
  the app's own `rowel.exe`, so it cannot go on the `PATH`. Rowel copies the
  tool to `%LOCALAPPDATA%\app.rowel.desktop\bin\rowel.exe` and adds that
  folder to your user `PATH` (`HKEY_CURRENT_USER\Environment`), then tells
  Windows the environment changed: terminals opened after that find
  `rowel`, ones already open do not. At every start the app refreshes the
  copy when an update brought a new one, moving aside a copy an agent is
  still running.

**Remove** takes the link, or the `PATH` entry and the copy, away again.
Uninstalling the app on Windows does not edit your `PATH`: remove the tool
first, or delete the entry afterwards.

The row shows the full path of the tool, with a copy button: the `rowel` on
your `PATH` once it is installed, the bundled binary before. An MCP config
should name the tool by that path. An agent the Dock, the Start menu or a
desktop launcher started does not read your shell's `PATH` (a macOS app gets
`/usr/bin:/bin:/usr/sbin:/sbin`), so a bare `rowel` is found only by an agent
started from a terminal.

Without the app — a CI runner, a server — download the standalone archive
from the release instead ([`serve.md`](serve.md#installing-the-command-line-tool)).

## Placeholders

An agent names a secret, it never holds one:

```
rowel://<lockbox>/<item>/<field>
```

- `lockbox` — the open lockbox's id, or its name as a slug (`Work (2026)` is
  `work-2026`: lower case, every run of characters that is not a letter or
  digit becomes one `-`), or the vault id of its data. The id and the name
  are this device's and can change; the vault id does not, and is what a
  `.env` moved in from Health is written with.
- `item` — the item's id, as `rowel_list_visible` returns it, or its title as
  a slug when that is unique in the lockbox.
- `field` — `password` or `otp` of a login, `apiKey` of an API key,
  `privateKey` of an SSH key, `body.<KEY>` for one variable of an env item,
  `number` or `cvc` of a card.

A placeholder is not a capability: knowing the name of a secret buys nothing
without a grant that covers it. What makes a grant is the user's answer to
Rowel's dialog (or a standing rule they wrote by answering "for N days").

## The keys

The first request of `rowel run`, `rowel redact`, `rowel hook post` or `rowel
proxy` creates this machine's **sidecar key**; the first tool call of `rowel
mcp` creates an **agent key** for the agent platform that launched it —
Claude Code, Codex and Cursor each get their own, with their own name, standing
rules and audit rows, so whichever was connected first does not lend the
others its name or its rules. Each record is a key pair and the name the
app knows the client by. An agent asks the app to let it in once — Rowel
shows the dialog and you give it a name. Agent and sidecar keys are apart
because the host refuses `resolve` to any client that is not a sidecar: the
model-facing surface (`rowel mcp`) holds a key that cannot resolve, whatever
it is asked to do.

**The sidecar is never let in by a dialog.** It is the one client a value is
handed to, and a dialog cannot tell this tool from a program that says it is
this tool, so no answer of yours makes a sidecar. Rowel enrols its own:

- **The app** runs the `rowel-cli` it carries, from inside its own bundle,
  and enrols the key that program tells it. This happens by itself the first
  time `rowel run`, `rowel proxy`, `rowel redact` or `rowel hook post` reaches
  a lockbox, with both switches on (**Agents** in Settings › Browser &
  agents, and the lockbox's **Agents can use items in this lockbox**); they
  are the consent, and what the sidecar may then use is still yours to
  allow, grant by grant. The key enrolled is one the tool mints when the app
  asks, replacing whatever the record held — a key the app only found there
  could be one another program put there and holds too — so the first
  command after a fresh install, and the first after the record was
  replaced, reads its key again and carries on. Use the `rowel` the app
  installs: a `rowel-cli` kept somewhere else keeps its keys in the same
  place and works, and it is always the app's own copy that is asked. A
  portable copy of the app carries no command line tool, so it enrols no
  sidecar and runs nothing in its place: `rowel run` and `rowel proxy` need
  the installed app, or a `rowel serve`.
- **`rowel serve`** enrols the keys its operator lists under `sidecars` in
  its config ([`serve.md`](serve.md#the-config-file)); `rowel status` shows
  the key to list.

A sidecar let in at the dialog by an earlier release is given no value until
it is enrolled. The app enrols the tool's own record where it stands, with
its name and standing rules, when the tool is the first to ask in that
lockbox after the update; if another program asked first the tool gets a
record of its own, and what its old rules allowed is asked for again. Any
other such record is listed in Settings as an agent, which is all it can
still do, and can be forgotten there.
Forgetting the command line tool in Settings ends its grants and removes its
rules; it is enrolled again the next time it is used. To stop it, turn off
Agents, or the lockbox's agent access.

Where they live:

- **macOS**: generic passwords in the login keychain, service
  `app.rowel.cli`, accounts `agent-claude-code`, `agent-codex`,
  `agent-cursor` (`agent-<platform>` for any other) and `sidecar`.
- **Windows**: Credential Manager entries under the same names.
- **Linux and everything else**: files readable by you alone, in
  `~/.config/rowel/` (`$XDG_CONFIG_HOME` when set): `agent-<platform>.json`
  and `sidecar.json`. A file is replaced whole, never rewritten in place, so a
  crash mid-write leaves the previous record.

Releases before one key per platform kept a single agent key (account or file
`agent`) that every platform shared. It is not thrown away: the first platform
to run `rowel mcp` after the upgrade takes it over — key, name, association
and standing rules — unless its name is another platform's default (still
"Claude Code", say, when Codex runs first), in which case it is left for that
one. Each other platform is asked for once, as on first use. The old record
is marked as taken (`adoptedBy`), which an older `rowel-cli` ignores and goes
on using the key. Two processes creating a key at the same moment take turns
on a lock file beside the records (`keys.lock`) and end with one.

The private half is the credential, and it never leaves `rowel-cli`: the
app stores the public half, and on every connection the CLI proves it holds
the private one. The proof is made for that one connection, so a broker the
CLI is pointed at with `ROWEL_BROKER` — or anything standing in for the
app's socket — is sent nothing it can use at the app. A broker too old to
check the proof is told nothing about the key: the command fails and says to
update Rowel. The other way round, an updated app or `rowel serve` lets a
new agent or sidecar in only if it proves its key, so a `rowel-cli` from
before this release keeps the associations it has and cannot make new ones.

A key made by a release before this one has no private half. The first run
after the update gives the record a pair and keeps the old key beside it
(`legacyKey`), which is never sent again: the CLI shows a lockbox that it
knows the old key, and the lockbox binds the client's record — name,
standing rules and all — to the new pair, with no dialog and a row in the
activity log. Each lockbox does this the first time it sees the updated CLI.
Until then that lockbox still lets in whoever presents the old key, as it
did before, and whoever holds the old key can be the one to bind the record:
the CLI is then asked for again, as a new client, which is the sign to
forget the old one in Settings.

The secure store is not gated by Touch ID or Hello — the CLI runs
unattended — and what it adds over a file differs by platform:

- **macOS**: the keychain item's access list names the `rowel-cli` that made
  it, so another program reading it makes macOS prompt you first.
- **Windows**: Credential Manager has no per-program access list: any
  program running as you reads the entry without a prompt. What it adds is
  encryption at rest under your Windows account, which a file under your
  profile lacks.
- **Linux**: a file readable by you alone, as above.

So a same-user process can read the private half from the store, without
being asked on Windows and Linux (`spec/10` Q9); grants, floors,
full-command-line targets and the rate limits bound what a lifted key buys.
Where there is a secure store a key is written nowhere else: if the store
cannot be written the command fails, rather than leave the key in a file any
program can read. A private half found in the file there is not used: no
release wrote one, so another program did.

A key written as a file by an earlier release is moved into the store the
first time it is read, and the file is overwritten with a one-line note,
`rowel-cli: this key is kept in <store>`, so that a later run whose store
cannot be read reports an error instead of minting a second key over the
first. A store that refuses (a locked or damaged keychain; anything but "no
such item") is stood in for by the file for that run, with one line on stderr
saying so; the move is tried again next run. The file is only read then,
never written.

## Reaching a broker

By default every command talks to the app on this machine, over the socket in
its data directory. Set `ROWEL_BROKER` to reach a broker elsewhere instead —
a `rowel serve` ([`serve.md`](serve.md)) on a CI runner or a dev VM:

- unset or empty: the app's socket, as today;
- `wss://host:port[/path]`: a WebSocket to that address over TLS. The certificate is verified
  against the platform's roots; a broker signed by a CA of your own needs
  `ROWEL_BROKER_CA=<path to a PEM>`, which adds that CA beside them;
- `ws://localhost:port[/path]` (or `127.0.0.1`, `[::1]`): the same in the
  clear, to a broker on this machine only. The channel's key exchange is not
  authenticated, so in the clear across a network whoever sits in the middle
  could swap the keys and read every value resolved through it; `ws://` to
  any other host is refused. A broker behind a reverse proxy is reached over
  the proxy's `wss://`, and the proxy speaks `ws://` to it over loopback.

Any other value is refused by every command with a message naming the
variable and the forms it takes. The channel is the same sealed one whichever
way it goes, and so are the keys: the broker asks to let each one in the
first time it sees it, as the app does. `rowel status` says which it tried
(`app:` or `broker: … at ws://…`).

## Proving identity to a Rowel Server

A job in CI has no one at the dialog. When `ROWEL_BROKER` names a Rowel
Server and the platform the CLI runs on can say what the job is, the first
`associate` under each key carries that statement as a *proof*, and the
server's trust policy decides instead of a person (`spec/02`, workload
identity). The CLI first asks the server for a challenge at
`https://<host>/v1/agent/challenge` (`http://` for a `ws://` broker), then
gets a token from one of two sources, tried in this order:

- **GitHub Actions.** With `ACTIONS_ID_TOKEN_REQUEST_URL` and
  `ACTIONS_ID_TOKEN_REQUEST_TOKEN` set, which the runner does for a job that
  may mint id tokens, the CLI asks the runner for a token whose audience is
  the server's audience followed by the SHA-256 of this connection's session
  key, so the token proves this channel and no other. The job needs:

  ```yaml
  permissions:
    id-token: write
  ```

- **A token file.** `ROWEL_WORKLOAD_TOKEN_FILE=<path>` sends the file's
  contents, trimmed, as the token, with the server's challenge nonce beside
  it: for a platform that mints tokens for a fixed audience, such as a
  Kubernetes projected service account token.

With neither set the association asks as before, answered with
`rowel approve`. A source that is set but cannot be read, or a server that
answers no challenge, is an error the command reports rather than a quiet
fall back to the ask: in CI nobody would answer it. The token is never
printed or logged, and is never sent to the app on this machine.

## Logs

Every command writes its log to stderr, never to stdout, which is the
protocol or the data of `mcp`, `native-host`, `run`, `redact`, `hook` and
`status`. A line is the command's name and the message, the shape of its
other messages (`rowel serve: config reloaded`), with no timestamp.
`ROWEL_LOG` sets the level: `error`, `warn`, `info`, `debug` or `off`. The
default is `warn`, what went wrong and nothing else, since `rowel run` and
`rowel redact` share stderr with the output they pass through; `rowel serve`
runs as a service and defaults to `info` ([`serve.md`](serve.md#logs)). A
value that names no level is said once and ignored. The level covers the
log alone: what a command prints as its answer or its refusal is printed
whatever it is.

## `rowel serve`, `rowel approve`, `rowel admin`

The same binary is the broker on a box without the app:

```
rowel serve [--data-dir <path>] [--lockbox <id>] [--config <path>] [--key-file <path> | --key-fd <n>]
            [--ws <addr>] [--no-socket] [--idle-lock <minutes>] [--ask-timeout <seconds>]
rowel serve --install-host | --uninstall-host [--data-dir <path>]
rowel approve [<id> [--item <id>] [--days N | --run] [--name <name>] [--account <n>] [--deny]] [--data-dir <path>]
rowel admin rules list|add|remove … | agents on|off [--lockbox <id>] | key-file <path> | lock
```

`serve` unlocks a device-held lockbox from the terminal or a key file and
serves agents over the socket and a WebSocket under standing rules from a
config file; `approve` answers the asks it queues; `admin` edits the rules,
a lockbox's agent access and the key file. All of it is in
[`serve.md`](serve.md).

A Rowel Server is not run or administered from this binary: it is a separate
product with its own. This one is only ever its client, as an agent or a
sidecar that proves its workload identity (below), over the API in
[`server-api.md`](server-api.md).

## `rowel status`

One line per fact: whether the app is reachable, whether the vault is open,
and for each key there is — each agent platform's, the shared agent key of an
earlier release if no platform has taken it over yet, and the sidecar's —
where it lives (`in the login keychain`, `in Credential Manager`, or the
file's path), whether the app has let it in — for the sidecar, enrolled it —
and the key's public half, which is what a `rowel serve` config names and
lets nobody in by itself. Exits 0 when the app is
reachable, 1 when it is not, and then says what to check: that Rowel is open
and Agents is on in Settings › Browser & agents. It changes nothing — a key the app does not know
yet is reported, not associated, and the shared key is not taken over.

## `rowel mcp`

A stdio [MCP](https://modelcontextprotocol.io) server for a coding agent.
Five tools, each a 1:1 mapping onto an agent action of the broker protocol
(`spec/04-protocol.md`). No tool ever returns a value: a sign-in is filled on
the page by the browser extension; a secret for a command or an API goes to
the sidecar.

| tool | asks for | returns |
| --- | --- | --- |
| `rowel_request_login { site, reason? }` | to sign in to `site` with one of the user's logins (`site` is an origin or a URL; only its origin is sent); the call waits for the user's answer | the grant: `grantId`, `state` (`active` or `pending`), `expiresAtMs`, `retryAfterMs` when pending because the dialog was busy (and then no `grantId`), `items` as `{ id, title, username }` |
| `rowel_request_secret { ref, mode, target, cwd?, reason? }` | to use the secret `ref` names (a placeholder) in `mode` `env` — `target` is the full command line, exactly as it will run, and `cwd` the folder it will run in (the server's own when left out) — or `header` — `target` is `[METHOD[,METHOD] ]https://host/path-glob`, e.g. `GET,POST https://api.stripe.com/v1/*`, never a query string, and a host may start with `*.` only above one registrable domain (`*.stripe.com`, never `*.com` or `*.github.io`) — or `token` — `target` as for `header` — or `body` — `target` is the one endpoint that takes the secret as data, `[METHOD ]https://host/path` with no `*`, e.g. `POST https://oauth2.googleapis.com/token`; the call waits for the user's answer | the grant as above, plus `use`: the one line that uses it — for env, `rowel run --grant <id> --env NAME=<ref> -- <command>`, good for one run; for header, token and body, the `X-Rowel-Grant: <id>` header and the placeholder to send through `rowel proxy`, and where in the request it goes |
| `rowel_wait { grant_id }` | the state of a grant left `pending` without a `retryAfterMs` (an approval routed to someone else); the desktop app answers at once, a server holds the call while the approval is routed; call again while it is still pending | the grant as it stands |
| `rowel_list_visible {}` | what the user has made visible to this agent | `items` as `{ ref, title, kind, fields }` |
| `rowel_end { grant_id }` | to end a grant; a sign-in grant also signs the browser out of the site | `{ ok: true }` |

`rowel_request_secret` is the agent's half of `env`, `header`, `token` and
`body` mode. The request names the placeholder's item and the one target the agent
will use it at; the grant is bound to that target and that mode, so a command
line other than the one asked for, a request to another host, path or method,
or a place in the request the grant was not asked for — the body under a
`header` grant, a header under a `body` grant — resolves nothing. For `env`
the grant is also bound to what the command is in `cwd` when it is asked for
([what a grant is held to](#rowel-run)): the program is looked up on the
server's `PATH`, which need not be the shell's, so one it does not find, or
finds elsewhere than the shell does, is named by its full path. The `use`
line says which folder and program the grant is for. Ask for
`body` only for an API that takes the secret itself as data in a JSON or form
body, such as an OAuth token exchange: the dialog tells the user the API may
keep or pass on what it receives there, and never offers "for N days" for it.
Ask for `token` for an API key item whose key is an OAuth refresh token and
which names a token URL and a client ID: the proxy puts in the header a
short-lived access token the app mints from it, and neither reaches the
agent. Asking for an item without a token URL or client ID is refused,
saying what is missing (`TokenNotSetUp`), and `rowel serve` refuses token
mode outright (`TokenUnsupported`).
The agent gets the grant id and the line to run; the value goes to the sidecar
that runs it — `rowel run` for env, `rowel proxy` for header, token and body.
An `env` grant is good for one run of the command, so the agent requests it
again before each further run: the user is asked again, unless a standing rule
names the line or they allowed it for the agent's session. Grants for the other
modes last their 15 minutes, for any number of requests.
The line names the command `rowel`, and says after it where that program
is: the full path of the binary serving the call. An agent whose shell does
not find `rowel` on its `PATH` runs it by that path. The path is given as it
is, not as a command line: which shell the agent runs, and how that shell
quotes a path, only the agent knows.

A `pending` *with* `retryAfterMs` means Rowel's one consent dialog was busy
with something else (another extension's ask, a passkey) and the request was
never put to the user, so no grant was issued and the reply names none. The
server asks again on the agent's behalf after that delay, while the call's
time lasts; a `pending` the agent still gets back is one to request again,
not one to wait on. An agent's first `associate` that finds the dialog busy
is sent again the same way, for up to a minute.

A refusal is a tool error (`isError: true`) whose text is `{ error, message }`
— `error` is the broker's code name (`AgentsDisabled`, `GrantDenied`,
`DatabaseNotOpened`, …) or `unreachable` when the app is not running.
`GrantDenied` is a no — the user's, or a rule's. `GrantUnanswered` means the
dialog went up and nobody answered it in time: it is not a refusal, does not
count toward the cool-down that repeated refusals start, and the message
says so, so a model asks again once the user is there rather than giving up.
`AuditUnavailable` means the app could not write the audit row the release
stood on, so it released nothing; it is the host's trouble, not the grant's,
and the same request may succeed once the log takes rows again.

How long a call takes. A request waits while the user decides, for at most 50
seconds from when the server read it — under the 60 seconds Codex documents as
its default `tool_timeout_sec` and Cursor's command-line agent allows a tool
call; Claude Code's default is hours — after which a dialog still up is
withdrawn and the agent is told `GrantUnanswered`. An agent's first call is
let in first, which is its own dialog of up to a minute that this does not cut
short. The server reads the next message while a call waits: `ping`,
`tools/list` and the handshake are answered at once, tool calls are served one
after another, and a call the client cancels (`notifications/cancelled`) is
answered with nothing — dropped if it has not started, and if it is waiting on
the dialog, the dialog is withdrawn from a second connection
(`withdraw-request`). An app from before that action cannot withdraw a dialog:
the call then ends when the dialog does. Nor can the dialog that lets an agent
in on its first call be withdrawn — the client is not in yet, so it has no
standing to — and it runs its course; a yes there still lets the agent in for
its next call.

`initialize` and `tools/list` work with the app closed; a tool call needs it
running and the vault unlocked.

`rowel mcp` tells the app what launched it, which is also which agent key it
uses: `--platform claude-code|codex|cursor|…` (default: `$ROWEL_PLATFORM`,
else what the MCP client calls itself in `initialize` — Claude Code says
`claude-code`, Codex `codex-mcp-client`, Cursor `cursor-vscode` — else the
variables the agent sets in what it launches, which Codex does not pass to an
MCP server at all, else `cli`) and `--name` for the name it introduces itself
as until the dialog gives it one (default: the platform's label).

## `rowel run`

```
rowel run [--grant <id>] [--env NAME=rowel://…]… [--env-file <path>] [--reason <text>] -- <cmd> [args…]
```

Runs one command with placeholders resolved into *its* environment and
nowhere else. The parent shell — and so the agent that typed the command —
never holds the value.

The variables to set come from three places, in order of precedence: `--env`
flags, then `NAME=rowel://…` lines of `--env-file` (blank lines and `#`
comments skipped, an `export ` prefix accepted), then every variable of the
inherited environment whose value starts with `rowel://`. A value that is not
a well-formed placeholder where one is expected is a usage error (exit 2):
you meant a secret, and would otherwise get the misspelling.

**The command line.** A grant in `env` mode names the *full* command line
(`spec/03`), so `rowel run` and everything that talks about its command must
write it the same way. The rule: the words after `--`, joined by one space,
each word bare unless it is empty or contains whitespace, a quote (`'` or
`"`), `$`, a backtick, `\`, `*`, `?`, `|`, `&`, `;`, `<`, `>`, `(` or `)` — in
which case it is in single quotes, with an embedded `'` written `'\''`. So
`sh -c 'echo $KEY'` is the line for the words `sh`, `-c`, `echo $KEY`, and it
is what the grant names, what every resolve is checked against, what the hook
writes, and what `rowel_request_secret`'s `target` has to be.

Rowel asks about a command line only when the dialog can show it whole and as
it is: at most 2,000 characters, with no control character (a newline or a
tab, even inside quotes) and no invisible or bidirectional formatting
character (a zero-width space, a right-to-left override, a variation
selector). A longer or multi-line script, or an argument with such
characters, goes in a file the command reads or runs.

**What a grant is held to.** Beside the line goes what it comes to: the
folder `rowel run` was started in, the program the first word is there (by
its path, or found on the `PATH`), and a SHA-256 over that program and every
file an argument names (`deploy.sh` in `sh deploy.sh`, `conf.json` in
`--config=conf.json`). When the program is a script, the interpreter its `#!`
line names is measured too, one step: for `#!/usr/bin/env node`, `env` and the
`node` it finds on the `PATH`. `rowel run` measures this when it asks and again right
before it resolves, and runs the path it measured, under the name you typed.
If anything differs from what the grant was given for, Rowel refuses it, and
stderr names the program and the folder this run found; a standing rule does
not apply, and you are asked. What follows from that:

- Updating a tool or editing a script means one more ask, and so does an
  argument naming a file the command writes (`--out report.json`), each time
  that file has changed.
- A program or a named file that `rowel run` cannot read (`sudo`, on some
  systems) cannot be measured, and is exit 1 with nothing asked.
- A script whose `#!` line cannot be followed is exit 1 with nothing asked:
  one over 256 bytes, one whose interpreter is not there, or one that gives
  `env` anything but one program's name (`#!/usr/bin/env -S node --flag`).
  Put the interpreter on the line instead, `/path/to/node --flag deploy.js`.
  Do the same where a grant from the MCP server is refused because its `PATH`
  finds another interpreter than the shell's.
- What those files load, other programs they start and the environment are
  not measured ([threat model](./threat-model.md#residual-risks-with-agents)).
- The app and this tool are updated together. An MCP server still running
  from before an update sends the line alone, which the app refuses: restart
  the agent.

With no placeholder at all the command simply runs; nothing is asked. Without
`--grant`, `rowel run` asks for one itself, under the sidecar key: the
placeholders' items, this command line as the target, mode `env`, and your
`--reason`. Rowel asks you (env mode is never silent unless a standing rule
names the full command line); a `denied`, or a refusal, is one line on stderr
and exit 1. A command line Rowel would not ask about (above) is a usage
mistake, said on stderr with what to do instead, exit 2, before anything is
asked. The grant is for this one command, so it is ended as soon as
every value is resolved, before the command starts: nothing after that needs
it, and a signal or a kill cannot leave it open.

A `--grant` you bring — from `rowel_request_secret`, say — is good for one run
too. Each `rowel run` is a run of its own, naming itself to the app by an id it
makes up as it starts; the first to resolve a value claims the grant, resolves
as many as its command needs, and ends it. Any other `rowel run` under the same
id is refused, whatever it asks for. The exception is a grant the user allowed
for the agent's session (**Allow for this run**), which serves every run of the
line for at most 8 hours and is left alone.

Every placeholder is then resolved under the grant for this command; one
the grant does not cover is named on stderr (never its value) and exit 1. The
child runs with those variables set and the rest of the environment inherited,
stdin passed through, stdout and stderr piped through the redactor (below) to
yours, and `rowel run` exits with the child's exit code — or 1 when a signal
ended it. A child that lives on and answers a line at a time, such as a
stdio MCP server, is heard a line at a time while it runs: the redactor
passes on every whole line at once unless a value holds a newline
([`rowel redact`](#rowel-redact)).

Exit codes: 2 for a usage mistake, 1 for denied, unreachable, not resolvable
or a child a signal ended, otherwise the child's.

## `rowel proxy`

```
rowel proxy [--listen 127.0.0.1:7400] [--allow-http]
            [--connect-timeout <seconds>] [--response-timeout <seconds>] [--idle-timeout <seconds>]
```

`header`, `token` and `body` mode: a local HTTP proxy that puts a secret into
one request. The agent calls an API through it with a placeholder where the key
would go and the grant's id in a header; the proxy resolves the placeholder
under that grant for where in the request it goes, swaps it into the outgoing
request, sends it straight to that host over TLS (plain HTTP only to this
machine, with `--allow-http`) and redacts the value from what comes back. The
agent's process, transcript and environment never contain the key.

Run `rowel proxy` (it keeps running; the first request creates and lets in
the sidecar key, as `rowel run` does), then point the SDK's base URL at it:

```
GET http://127.0.0.1:7400/https/api.stripe.com/v1/balance
Authorization: Bearer rowel://work/stripe/apiKey
X-Rowel-Grant: <grant id from rowel_request_secret>
```

- **Addressing**: `/https/<host>/<path>?<query>` is sent to
  `https://<host>/<path>?<query>`; `<host>` may carry a port. `/http/<host>/…`
  is served only with `--allow-http`, and only when `<host>` is this machine
  (`localhost`, an address in `127.0.0.0/8`, `[::1]`), for a dev server: a key
  sent in the clear across a network is a key given away, so a grant for any
  other host is used over TLS or not at all. A grant names no scheme, so one
  for a host on this machine covers it over either. Path-prefix addressing
  because every SDK takes a base URL, which is all the agent needs; a
  `CONNECT` forward proxy with a local CA is not offered (it would mean
  installing a CA in the agent's trust store).
- **The grant**: `X-Rowel-Grant` is required. Every `rowel://…` placeholder
  in a request header value, and in the body when `Content-Type` is
  `application/json` or `application/x-www-form-urlencoded` (there also in
  its percent-encoded form, `rowel%3A%2F%2F…`), is resolved under that grant
  for this host, path (without the query) and method, and for where it is —
  each distinct placeholder once per place per request, every request a use
  — and replaced in place. A placeholder anywhere in the URL is refused:
  URLs land in logs upstream. A request with no placeholder to put in is
  refused too (`no_placeholder`), never forwarded: the resolve is what checks
  the grant covers the host, path, method and place, so the proxy forwards
  only what a live grant covers. Call an API that needs no secret directly.
- **Where in the request**: a placeholder in a header is resolved for a
  header, which a `header` grant covers; one in the body for the body, which
  only a `body` grant covers. A `header` grant's value never goes into a
  body, where an API takes it as data it may store or pass on (a mail's
  content, a gist, a comment, a webhook's payload); a `body` grant's never
  into a header. The app makes the check at every resolve, so a request
  carrying a placeholder where its grant does not reach is refused (`403`,
  naming the placeholder and the place) and nothing is sent. A header grant
  covers any request header, not one header by name. A `rowel proxy` from
  before `body` resolves every placeholder as a header's.
- **A `token` grant** is resolved for a header, as a `header` grant is, but
  what goes where the placeholder stood is an access token, not the item's
  key: the key is an OAuth 2.0 refresh token, which the app exchanges at the
  item's token URL for an access token it keeps until shortly before it
  expires. The proxy never holds the refresh token or the client secret, and
  redacts the access token from the response like any released value. A
  placeholder in the body under a token grant is refused.
- **The host**, everywhere an HTTP target names one (the grant
  `rowel_request_secret` asks for, every resolve, `rowel redact --http`): lower
  case, with the port when it is not the scheme's default (`localhost:3000`
  stays, `api.example.com:443` is `api.example.com` under https), IPv6
  brackets kept. One rule, so a grant for a dev server on a port matches the
  requests it was asked for. A grant's host may be `*.` and a parent, for
  the parent's subdomains (not the parent itself), and never reaches past one
  registrable domain, by the public suffix list with its private section: a
  request for `*.com`, `*.co.uk`, `*.github.io`, `*.herokuapp.com` or
  `*.s3.amazonaws.com` — where anyone can register a name — is refused before
  anyone is asked, as is a bare `*`; and a `*.` match stops at a suffix inside
  its parent, so `*.amazonaws.com` never matches `bucket.s3.amazonaws.com` or
  an EC2 host. Name such a host exactly. An IP address has no subdomains.
  A `body` grant names one host and one path, with no `*` in either.
- **The path** is matched as it is sent, without the query: a `*` runs over
  any characters, `/` included. A `..` or `%2e%2e` segment is collapsed first,
  so the grant is checked against the path it leads to. One that only a server
  would collapse is refused (`400`), because the server would act on another
  path than the one checked: a `.` or `..` segment that shows once the path is
  percent-decoded as many times as it goes, a backslash is read as a slash and
  a segment is cut at a `;`, `?` or `#` (`..%2F`, `..%5C`, `%252e%252e/`,
  `..;/`). A grant asked for such a path is refused before anyone is asked. An
  encoded slash with no dot segment is sent and matched as written, so
  GitLab's `/api/v4/projects/group%2Fproject/…` and npm's `/@scope%2Fname`
  work.
- **How a value is written** depends on where it lands, decided once per
  request from the content type: as is in a header; JSON-escaped in a JSON
  body (a placeholder in a JSON document is always inside a string, and the
  string becomes the one you wrote with the value in it); form-encoded in a
  form body, whether you wrote the placeholder plain or percent-encoded. A
  value holding a quote, a backslash, `&` or `=` therefore cannot
  restructure the document or add a field.
- **Redirects are not followed.** The grant was checked for the host, path
  and method you asked for, not for wherever the upstream points next, so a
  3xx comes back to you — status and body, redacted like any response — with
  its `Location` addressed through the proxy: `/other` or
  `https://elsewhere.example/x` comes back as `/https/<host>/other` or
  `/https/elsewhere.example/x`, a path on the proxy. Your client follows it
  (or you rebuild the hop) back through the proxy, where it is a request of
  its own with its own grant check: a hop to a host the grant does not name
  is refused there, and nothing ever goes to it directly. A hop that carries
  no placeholder (a client that drops `Authorization` on a redirect) is
  refused as `no_placeholder`; follow it directly or put the placeholder back. A `Location` that
  is not an `http`/`https` URL is dropped.
- **Forwarding**: the method and headers are kept; `X-Rowel-Grant`, `Host`,
  `Content-Length` and the hop-by-hop headers (`Connection`, `Keep-Alive`,
  `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) are dropped.
  The body is buffered whole, at most 32 MiB. The request goes straight to
  the host the path names: a proxy set in the environment (`HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY`) or the system's settings is not used, since
  whoever starts `rowel proxy` chooses its environment and a proxy there
  would be handed the value. A network that lets traffic out only through a
  proxy cannot be reached through `rowel proxy`.
- **The response** is asked for unencoded (`Accept-Encoding: identity`,
  whatever your client sent), since a compressed echo of a value would pass
  the redactor; an upstream that answers encoded anyway gets a `502`. Status,
  headers and body come back with every value this request released redacted (its placeholder in its place, in headers and
  body alike, through the same redactor as `rowel run`); hop-by-hop headers
  are dropped.
- **The body streams.** Each chunk goes through the redactor as it arrives
  and on to you, so a server-sent event stream reaches you while it runs and
  a large download is never held whole. Redacting can change the length
  before the end is known, so `Content-Length` is dropped and the body comes
  chunked. The redactor's lag applies ([`rowel redact`](#rowel-redact)):
  the last bytes read, one fewer than the longest form of a released value
  (55 for a key of 40 letters and digits, whose base64 is 56), wait until more arrives
  or the body ends, and nothing flushes them on a timer — except what comes
  before the last newline read, which goes on at once when no released
  value holds a newline. A server-sent event therefore reaches your client
  as soon as its closing blank line does. An upstream that fails or falls silent mid-body
  (`--idle-timeout`) cannot be answered with a status any more, since `200`
  went out with the headers: the proxy closes the connection before the
  body's end, so your client reports an incomplete body (curl exits 18)
  rather than a clean end, the held tail is not sent, and stderr says the
  answer was cut short and why.
- **Timeouts** bound each wait, never a whole exchange, so a quick call and
  a stream that runs for an hour are both served. Each takes a whole number
  of seconds from 1 to 86400 (a day): `--connect-timeout`
  (default 10 seconds) to connect to the upstream, the TLS handshake
  included; `--response-timeout` (default 300) from sending the request to
  the upstream's status and headers, as long as an API may think before it
  answers at all, which for a model's completion asked for unstreamed is
  minutes; and
  `--idle-timeout` (default 300) for the longest pause in the upstream's
  body, before its first chunk or between two. Running out of either of the
  first two is a `504` (`upstream_timeout`); of the third, an answer cut
  short (above). Your side has 30 seconds to send a request's headers, a
  connection idle that long between requests is closed, and a body that
  stops coming for that long before its end is refused (`408`).
- **Limits**: 60 requests a minute per grant (a bucket of 60, refilled one
  a second), so a looping agent cannot hammer an upstream with a real key. A
  bucket is kept only for a grant the app has accepted, from the first
  request whose placeholders resolved under it: a made-up id is refused and
  takes no memory.
- **Logging**: one line on stderr per request — method, `/https/<host>/<path>`
  and the status, once the status is known; never the query, a header or a
  body. An answer cut short mid-body adds a line saying why. A connection
  the proxy cannot accept (no file descriptor left, say) is logged and the
  proxy goes on, trying again a second later.
- **Listening**: the loopback address only; a `--listen` on any other address
  is a usage error. The proxy holds the sidecar key and must not be reachable
  from the network.

Refusals are JSON, `{ "error": "<word>", "message": "…" }`, naming the
placeholder when one is at fault and never a value:

| status | `error` | when |
| --- | --- | --- |
| 400 | `bad_request` | a path not of the form `/https/<host>/<path>`, `/http/` without `--allow-http` or to a host not on this machine, a placeholder in the URL, an encoded `.` or `..` segment in the path |
| 400 | `no_placeholder` | nothing in the headers or the JSON or form body to put a value in |
| 400 | `bad_header` | a resolved value that cannot be sent as a header |
| 403 | `no_grant` | no `X-Rowel-Grant` |
| 403 | the broker's code name (`GrantDenied`, `GrantExpired`, …) or `unreachable` | a placeholder the grant does not cover — another host, path or method, or a place in the request the grant was not asked for — or the app not running; under a `token` grant also `TokenNotSetUp` (the item names no token URL or client ID) or `TokenUnavailable` (its token URL issued no access token) |
| 503 | `AuditUnavailable` | the app could not write the `used` row, so it released nothing |
| 408 | `request_timeout` | a request body that stopped coming for 30 seconds before its end |
| 413 | `body_too_large` | a body over 32 MiB |
| 429 | `rate_limited` (with `Retry-After`) | the bucket is empty |
| 502 | `upstream` | the upstream could not be reached, or failed before its answer began |
| 504 | `upstream_timeout` | the upstream not connected to within `--connect-timeout`, or not answering within `--response-timeout` |

## `rowel redact`

```
rowel redact [--grant <id> --ref <rowel://…>… (--command <line> | --http <METHOD> <host/path>)]
```

The redactor as a filter: stdin to stdout. Its values come the only
legitimate way, by resolving each `--ref` under the grant at the place the
grant names (`--command` for an env grant, `--http GET api.stripe.com/v1/balance`
for a header grant; `--http` resolves for a request header, so a body grant
releases nothing to it). It is a run of its own, so it is refused an env grant
a `rowel run` has used, and uses up one that none has. With no `--ref` it
copies. Whoever writes the input can test guesses at the value: a guess that
is the whole value comes back as the placeholder
([threat model](./threat-model.md#residual-risks-with-agents)).

The redactor replaces every occurrence of a released value with its
placeholder, in the value's exact bytes and in the forms a program commonly
prints it: standard and URL-safe base64 (padded or not), percent-encoded
(RFC 3986, upper-case hex) and JSON-escaped. It streams at a constant lag:
the last bytes it has read, one fewer than the longest form, are held
until more output comes or the stream ends, whatever they are, so a value
split across two reads is still caught and how soon output appears never
says whether it began like a value. Output therefore trails by up to that
many bytes (a prompt the program prints may wait for more or for
the end), and there is no flush on a timer: one would print a slowly printed
value in pieces. The one exception is a newline: when no released value
holds one, no match can span one, so everything up to the last newline read
is settled and goes out at once. Line-by-line output, such as a stdio MCP
server's replies, is then passed on a line at a time; a value that holds a
newline (a PEM key, say) keeps the constant lag for the whole stream. It is a safety net, not a guarantee: a value
hashed, truncated, printed in parts, or transformed any other way passes.
**Values shorter than 6 bytes are not matched at all** — a needle that short
would redact ordinary text.

## `rowel hook`

```
rowel hook pre|post [--platform claude-code|codex|cursor]
```

A coding agent's tool hooks: one event read as JSON on stdin, the hook's
answer written on stdout, nothing when there is nothing to say. The platform
is detected from the environment the agent runs the hook in (`$CLAUDECODE`,
`$CURSOR_TRACE_ID`, `$CODEX_SANDBOX`, or `$ROWEL_PLATFORM`); `--platform`
says it outright.

- **`pre`** — a shell command of the form `NAME=rowel://… [NAME2=rowel://…] cmd args…`
  (one plain command: no `|`, `&&`, `||`, `;`, newline, redirection,
  backtick, `$(` or `${`) is rewritten to
  `rowel run --env NAME=rowel://… -- cmd args…`, with the arguments quoted
  by the rule above, so the agent's own shell never has the value. Anything
  else is left untouched. `rowel` is written as the hook was invoked, so the
  rewritten command finds the same binary.
- **`post`** — the CLI's exposure check, the counterpart of the extension's.
  For a `rowel run --grant <id> --env NAME=rowel://… -- …` command, the
  placeholders are resolved under that grant at that command line and the
  tool's output scanned for the values. A hit ends the grant (a refusal is
  ignored: the grant may be an agent's, which only it can end) and adds a
  line of context for the agent saying a secret released under grant `<id>`
  appeared in the output and the grant was ended — never the value. This
  checks grants the user allowed for the agent's session: one good for a
  single run is over once that run has its values, so the hook is served none
  and says nothing, and what checks that run's output is `rowel run`'s own
  redactor. No
  grant in the command (`rowel run` asked for and ended its own), no
  placeholders, or no hit: nothing. The file of `--env-file` is not read by
  the hook. The command is measured again in the folder the event names
  (`cwd`), with the hook's own `PATH`: where that comes to something other
  than the grant was given for — the command rewrote a file its line names,
  say — nothing is resolved and the output is not checked.

What each platform's hooks can do, from their documentation:

| platform | event | can rewrite the command | can add context after |
| --- | --- | --- | --- |
| Claude Code | `PreToolUse` / `PostToolUse` on `Bash` ([docs](https://code.claude.com/docs/en/hooks)) | yes: `hookSpecificOutput.updatedInput` replaces the whole `tool_input` | yes: `hookSpecificOutput.additionalContext` |
| Codex CLI | `PreToolUse` / `PostToolUse` on `Bash` ([docs](https://developers.openai.com/codex/hooks)) | yes: `updatedInput` beside `permissionDecision: "allow"`, which Codex requires | yes: `hookSpecificOutput.additionalContext` |
| Cursor | `preToolUse` / `postToolUse` on `Shell` ([docs](https://cursor.com/docs/agent/hooks)) | yes: `updated_input` beside `permission: "allow"`; `beforeShellExecution` cannot | yes: `additional_context` |

The hook reads `tool_input.command` on every platform; the output it scans is
Claude Code's `tool_response` (an object with `stdout` and `stderr`), Codex's
`tool_response` (tool-specific; its docs do not fix Bash's shape) and
Cursor's `tool_output` (a JSON string), each scanned as text so a value in
any field is seen. On Claude Code the rewrite carries no permission
decision: the rewritten `rowel run` goes through the platform's own permission
rules as the original would have, and Rowel's dialog gates the secret. On
Codex and Cursor the platform applies a rewrite only beside an `allow`, so
there the dialog is the gate. A platform whose hook cannot rewrite a command
gets the MCP tool plus `rowel run` by hand: the agent calls
`rowel_request_secret` and runs the `use` line.

Claude Code, in `~/.claude/settings.json` or the project's `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "rowel hook pre" }] }
    ],
    "PostToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "rowel hook post" }] }
    ]
  }
}
```

Codex, in `~/.codex/hooks.json` (or the project's `.codex/hooks.json`), the
same shape:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "rowel hook pre" }] }
    ],
    "PostToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "rowel hook post" }] }
    ]
  }
}
```

Cursor, in `.cursor/hooks.json` (project) or `~/.cursor/hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [{ "command": "rowel hook pre --platform cursor", "matcher": "Shell" }],
    "postToolUse": [{ "command": "rowel hook post --platform cursor", "matcher": "Shell" }]
  }
}
```

### Connecting an agent

For the local app, enable **Allow access for the CLI and AI agents** in
Settings › Browser & agents, and turn on agent access in the open lockbox.
The CLI and MCP server do not require browser autofill. `rowel status` tests
the shared connection, not permission to use a secret: with only autofill on,
the app is reachable but agent requests are refused. With both switches off,
the app does not answer on the local socket, and the command line reports it
as not reachable and names the switch to turn on.

For Claude Code, Codex and Cursor, **Connect** in Settings › Browser & agents
› AI agents writes the configuration below for you
([agents.md](agents.md#coding-agents)).

For `rowel_request_login`, also enable **Fill logins in your browser**.
The agent must drive a browser profile with the Rowel extension installed
and connected to this app. A fresh profile an automation tool launches has none:
install the extension in the profile the agent uses and let it connect first.
When the grant ends, session end signs that profile out of the site's domain.

Claude Code (here `/usr/local/bin/rowel` stands for the path Settings ›
General › Command line tool shows, written out in full — these files do not
expand `~`):

```bash
claude mcp add rowel -- /usr/local/bin/rowel mcp
```

Codex, in `~/.codex/config.toml`:

```toml
[mcp_servers.rowel]
command = "/usr/local/bin/rowel"
args = ["mcp"]
```

Cursor, in `.cursor/mcp.json` (project) or `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "rowel": { "command": "/usr/local/bin/rowel", "args": ["mcp"] }
  }
}
```

A bare `rowel` works only for an agent started from a terminal whose `PATH`
has it; see [Installing](#installing). A Windows path needs each backslash
doubled in JSON and in a double-quoted TOML string, or forward slashes in its
place.
