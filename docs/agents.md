# Agents

Rowel lets an AI agent use your logins and API keys without ever holding them.
The agent asks for one item at one place; you approve it in Rowel's dialog, once
or for a number of days; Rowel uses the credential where it is needed, by
filling the login in the browser or putting the key into one command or one
HTTP request; and every decision and use is written to a log you can read in
Settings › Health. The agent gets back a grant id and an outcome, never the value,
so a prompt injection, a leaked transcript or an `env` dump yields placeholders.

This works with coding agents (Claude Code, Codex, Cursor) through the `rowel`
command line tool, and with agentic browsers (Claude in Chrome, Comet, a
Browser Use script) through the Rowel browser extension. Everything runs on
your machine against your own vault; there is no server in the loop.

## Turning it on

Two switches, both off by default:

1. **A lockbox for agents.** Make a lockbox for the items agents may use, the
   way you would split Personal from Work, and put the logins and API keys
   they need in it. In that lockbox's settings turn on **Agents can use items
   in this lockbox**. A lockbox with this off never answers an agent, whatever
   you approve elsewhere.
2. **The Agents switch.** In Settings › Browser & agents turn on **Allow
   access for the CLI and AI agents**. The CLI and MCP server work without
   browser autofill. Turning on agent access does not register a browser
   extension. Run `rowel status` to check the connection.

For browser sign-ins, also turn on **Fill logins in your browser** and pair
the extension in the profile the agent drives. Turning off autofill does not
disconnect coding agents. Turning off agent access revokes their grants and
leaves personal autofill alone.

Agents are served only while Rowel is unlocked and the lockbox they use is the
open one. Locking Rowel ends every grant.

Your own autofill keeps working from your other lockboxes meanwhile: with
the agents' lockbox open, your browser extension and iOS AutoFill still fill
your logins from every lockbox whose **Fill from this lockbox when another
is open** switch is on (see [browser-extension.md](./browser-extension.md#which-lockboxes-answer)).
That reach is a person's alone. An agent, an extension in agent mode or
marked **Used by an AI agent**, and every fill under a grant are answered
from the open lockbox and no other. So is every browser paired in a lockbox
with agent access on, marked or not: pair an agent's browser in the agents'
lockbox and it stays there, and pair your own browser in one of your other
lockboxes.

## Agentic browsers

For a browser profile an agent drives, open the Rowel extension's popup and
turn on **Agent mode**. The popup then shows one screen, "Agent mode is on",
with a **Turn off** button, and the extension stops drawing its icons and
menus in pages, so the agent cannot click through the extension itself.

While agent mode is on, every fill is a grant. When the agent reaches a login
page, Rowel comes forward with a dialog that names the site, the login it would
fill and, when an agent asked for it, the agent and its reason. You answer:

- **Allow once**: fills this login on this site now, and for the rest of the
  same sign-in within the grant's 15 minutes (the TOTP step, a username-first
  second page, a retry).
- **Allow for this run** (offered only when an agent's request names a run;
  every request from the `rowel` command does, and for `rowel mcp` the run is
  the agent's session): the same, and further requests the agent marks as the
  same run are allowed without asking, for at most 8 hours. The agent decides
  what a run is, so the 8 hours are the limit; ending the grant in Settings
  ends it sooner.
- **Allow for N days**: the same, and writes a standing rule for this client,
  this login and this site, so the next visit fills without asking until the
  rule ends. The default N is set in Settings › Browser & agents (**Default
  length of a standing rule**, 1 to 90 days).
- **Deny**: fills nothing.

Cards and identities ask for a second check on top, Touch ID, Face ID or
Windows Hello, or your master password where there are no biometrics. A
check that fails leaves the dialog up and says so: try again until the
request times out, or deny it. Wrong passwords count toward the same lockout
as the lock screen's.
Passkeys always ask, agent or not: your tap is the user-presence gesture the
site requires.

After a fill, the extension checks that the page did not end up showing the
password or the code as text (a login form that echoes the password on error,
a debug page). If it did, the fields are emptied, the grant ends and you see
a notification. The check reads text, not pixels.

Standing rules, active grants and connected agents are listed in Settings ›
Browser & agents: **Rules** with **Remove**, **Active grants** with **End**, and
**Connected extensions and agents** with **Forget**. Forgetting a client ends
its active grants (and an agent's grant its extension was filling under) and
removes its standing rules, so letting the same client in again starts it
from nothing. Turning the Agents switch off, or a lockbox's agent access off,
ends every active grant.

## Coding agents

With **Agents** on, Settings › Browser & agents lists the agents Rowel can
connect under **AI agents**: Claude Code, Codex and Cursor. **Connect** registers Rowel's MCP
server with that agent, under the name `rowel` and by the tool's full path, so
nothing has to be on your `PATH`. Claude Code and Codex are asked to add it
through their own `mcp add` commands; for Cursor, which has no such command,
one entry is written to `~/.cursor/mcp.json`. **Disconnect** takes it out
again. A session of the agent that is already open finds the server the next
time it starts. *Not found* means Rowel did not find the agent's command
(`claude`, `codex`) or its folder (`~/.cursor`).

The rest of this section connects an agent by hand: one Rowel does not list,
or one it did not find.

Install the command line tool from Settings › General › **Command line tool**.
**Install** puts it on your `PATH` as `rowel`. On macOS and Linux that is a
link in `/usr/local/bin` when you can write there, else in `~/.local/bin`; the
row tells you when that folder is not on your `PATH`, which on macOS it is not
unless your shell profile adds it. On Windows Rowel keeps a copy named
`rowel.exe` in a folder of its own and adds that folder to your user `PATH`;
terminals opened after that find it. **Remove** takes it off again.

The row also shows the tool's full path, with a button that copies it. Use
that path in an MCP config. An agent started from the Dock, the Start menu or
a desktop launcher does not read your shell's `PATH` (a macOS app gets only
`/usr/bin:/bin:/usr/sbin:/sbin`), so a bare `rowel` is found only by an agent
started from a terminal that has it on its `PATH`.

`rowel mcp` is a stdio MCP server. Connect it to your agent; below,
`/usr/local/bin/rowel` stands for the path the row shows.

Claude Code:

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

Write the path out in full: these files do not expand `~`. A Windows path,
such as `C:\Users\you\AppData\Local\app.rowel.desktop\bin\rowel.exe`, needs
each backslash doubled in JSON and in a double-quoted TOML string, or forward
slashes in its place.

The first tool call asks Rowel to let the agent in, as a browser extension
does: Rowel shows a dialog naming the kind of client and the platform, and you
give it a name. The tools it gets are listed in
[`docs/cli.md`](./cli.md#rowel-mcp); none of them returns a value.

That dialog never lets in anything that is handed a value. The one client
that is — `rowel run` and `rowel proxy`, which put a secret into a command or
a request — is the command line tool Rowel carries, and Rowel sets it up by
itself, asking nobody, the first time it is used with both switches on
([`docs/cli.md`](./cli.md#the-keys)). So there is no dialog an agent could
raise to make itself that client.

**Logging into a site.** The agent calls `rowel_request_login` for a site.
Rowel asks you in the same dialog as above, with the agent's reason. On
approval the Rowel browser extension fills the login in the open tab at that
site, so the agent must drive a browser profile that has the extension
installed and connected to this Rowel. The dialog tells you that when the
grant ends, Rowel signs that browser out of the site: on expiry (15 minutes),
when the agent calls `rowel_end`, when you end it in Settings, or when the page
exposed the secret, the extension deletes that site's cookies in the profile
that filled it. Safari's extension has no cookies API, so there you sign out
yourself.

## API keys and `.env` values

An agent names a secret by a placeholder and never sees it:

```
rowel://<lockbox>/<item>/<field>
```

for example `rowel://work/stripe/apiKey` or `rowel://work/backend-env/body.DATABASE_URL`.
The parts are the lockbox's name, the item's title and the field, each as a
slug; the exact rules and the field names per kind are in
[`docs/cli.md`](./cli.md#placeholders).

- **For one command**: `rowel run --env STRIPE_KEY=rowel://work/stripe/apiKey -- stripe balance retrieve`
  asks you to allow that exact command, in that folder, runs it with the value
  in its environment only, and passes its output through a redactor that
  replaces the value with the placeholder. The agent's shell never has the
  value. **Allow once** is one run of the command: running it again asks again.
  **Allow for this run** is every run of that command in the agent's session,
  for at most 8 hours; when `rowel run` asks for itself, as it does above, it is
  the session, so that answer too is one run. See
  [`rowel run`](./cli.md#rowel-run).
- **For an API**: run `rowel proxy` and point the SDK's base URL at
  `http://127.0.0.1:7400/https/api.stripe.com`. The agent sends the
  placeholder where the key would go and the grant id in an `X-Rowel-Grant`
  header; the proxy swaps in the value, forwards over TLS and scrubs it from
  the response. A request with no placeholder is refused, never forwarded:
  the proxy carries only what a grant covers. The value goes in a request
  header, such as `Authorization`, and nowhere else: a grant for a header
  puts nothing into the request's body. An API that takes the secret itself
  as data in a JSON or form body (an OAuth token exchange, say) needs a grant
  asked for the body, for that one endpoint; the dialog tells you the API
  receives the value as data and may keep or pass it on, and offers no
  **Allow for N days** for it. See [`rowel proxy`](./cli.md#rowel-proxy).
- **For an API that takes short-lived tokens**: an API key item can say
  where it mints them, under **Token URL** (an HTTPS address), **Client ID**
  and, when the provider issued one, **Client secret**, with the key itself
  being an OAuth refresh token and the item's scopes sent as `scope`. A grant
  in `token` mode then puts an access token in a request header where the
  placeholder stood: Rowel asks the token URL for one with the refresh token
  (OAuth 2.0's refresh-token grant), keeps it until shortly before it
  expires, Rowel locks or the key or token settings are edited, and the proxy
  redacts it from responses like any value. The refresh token and the client secret never leave Rowel. When the
  provider issues a new refresh token, Rowel saves it in the item before the
  access token is used, and if it cannot save it, uses nothing. Only the app
  makes the exchange, to a public HTTPS address, following no redirects;
  `rowel serve` refuses token mode. A token grant covers request headers
  only: never a body, and never a command's environment. An item with no
  token URL or client ID is refused, saying so.
- **Hooks**: with `rowel hook pre` and `rowel hook post` configured as the
  agent's shell hooks, a command the agent writes as `STRIPE_KEY=rowel://… cmd`
  is rewritten into the `rowel run` form before it runs, and output that shows
  a value released for the agent's session is pointed out to the agent. The
  configuration for each
  platform is in [`rowel hook`](./cli.md#rowel-hook).

Either way the dialog shows the exact place the secret goes: the full command
line, or the host, path and methods and whether the value goes in a header or
the body, or a token minted from it in a header. The command line is shown
whole, wrapped, with the answers after it; Rowel refuses to ask about one longer
than 2,000 characters or holding a newline, a tab or an invisible or
bidirectional formatting character, which could make it read other than it runs,
and the agent is told to put such a script in a file. Under the line are the
folder it runs in and the program it runs, as a full path. Rowel checks both
each time the value is asked for, along with the contents of the program and of
every file the line names (`deploy.sh` in `sh deploy.sh`), and of the
interpreter when the program is a script (`node` for `#!/usr/bin/env node`): if
any of them differs from what you allowed, a rule does not apply and you are
asked again, and a grant you already gave is refused. So expect one more dialog
after you update a tool or edit a script. **Allow for N days** writes a rule for
exactly that place, and a rule for a header never covers the body. A rule for a
command written before Rowel checked this names only the line: it stays in the
list until it ends or you remove it, and you are asked again. A command in `env`
mode always asks unless a rule names its full command line, because the command
itself can print what it is given. A host written as `*.example.com` stands for
the subdomains of that one site and never reaches past it: Rowel refuses to ask
about `*.com`, `*.github.io` or any other suffix under which anyone can register
a name, and a `*.amazonaws.com` grant does not reach a bucket under
`s3.amazonaws.com`.
A path with a `..` in it, plain or encoded (`/v1/public/..%2Fcharges`), is
never asked about either, and no grant covers one in a request: it reads as
one place and a server may take it for another.

## SSH keys

Rowel can also be the SSH agent `ssh` and `git` sign with, the open
lockbox's SSH items its keys. Every signature is a grant in the same dialog,
listed with the same rules and grants and logged in the same activity
panel. It has a switch of its own, under **SSH agent** in Settings › Browser
& agents, and needs neither of the two above. See
[`docs/ssh-agent.md`](./ssh-agent.md).

## Org lockboxes and a Rowel Server

A company that runs a Rowel Server can hand you lockboxes it holds, so that
its agents can use them while nobody is at a keyboard and you can approve
what they ask for from your own Rowel. The app's side of that is in Settings
› Lockboxes › **Rowel Server**:

- **Connect.** Enter the server's address and sign in; the browser opens on
  the server's sign-in page, which is your company's, and comes back to Rowel.
  Rowel enrolls this computer as one of your devices under its host name.
- **A pending device.** A new device is *pending* until one of your already
  approved devices, or an admin, approves it. Each device shows a short
  fingerprint of its enrollment key; compare the one on the new device's
  screen with the one in the list before you tap **Approve**. Until then the
  server hands the device no keys, so a stolen sign-in alone opens nothing.
- **Add.** Once approved, the server lists the org lockboxes you may hold;
  **Add** puts one beside your other lockboxes, synced through the server
  rather than through your cloud account. It opens with your master password
  like the rest, has its own agent-access switch, and cannot be renamed or
  re-keyed from here: its name and its key are the server's. If the server
  rotates a lockbox's key, your copy follows at its next sync.
- **Approvals.** While Rowel is unlocked, a request an agent makes at the
  server for one of your lockboxes reaches you in the same dialog as a local
  agent's, with the company named. Allow once, for N days or deny, as before;
  cards and identities take the same second check. Your answer goes back to
  the server, which keeps the log for its own grants; nothing is written to
  your Settings › Health for them.

What is different about an org lockbox, in one line: the server can open it.
Its key is not derived from your password; the server minted it and holds a
copy under its own root key, which is what lets it serve an agent at 3 a.m.
Rowel says so when you add one. Everything else is unchanged: a client of
kind `agent` still never receives a value, in any tier.

## What you will see in Settings › Health

Settings › Health has an **Agent activity** panel:

- the last seven days of uses and exposures, one row per event, and below
  them the requests that were refused, with the reason (no rule allowed it,
  you refused, the ask timed out, and so on), so however many refusals there
  are they never push a use out of view;
- standing rules older than 30 days, so a "for 7 days" you kept renewing does
  not become permanent without your noticing;
- agents that have not been seen in 90 days, with **Forget** beside each;
- **Verify the log**, which walks every device's chain of rows and names the
  first one that does not hold: a missing row, one that does not follow the
  row before it, or one that was altered.

A row says who did what with which item, where, and how it was decided. Read
together, the rows of one sign-in look like this:

```
09:14:03  Claude Code (run 7f3a…) asked to fill the github.com login alex@…
          policy: ask
09:14:09  allowed by you (Touch ID)
09:14:10  filled github.com, submitted, nothing exposed
09:29:10  grant ended (expired), signed out of github.com
```

A row never holds a password, a code, a URL's query string or the user name
in a URL. An agent that keeps asking for what it is refused is slowed down,
and while it waits its requests leave one row, not one each. The log lives
inside the lockbox, so it is encrypted with it, syncs with it and comes back
with a restore; two devices end up with the union of their rows. Rows older
than a year are pruned.

## What is and is not protected

The full account is in the threat model's [Agents](./threat-model.md#agents)
section. In short:

- Rowel never hands an agent a secret value. What the agent holds is a grant
  id, which is good only for the item, place and mode you approved, and only
  until the grant ends.
- **An agent can test guesses at a value it holds a grant on.** The redactor
  replaces the value wherever it stands in its input, and with
  [`rowel redact`](./cli.md#rowel-redact) the agent writes that input: it can
  pass a whole list of guesses through at once and see which one is replaced.
  A value it can list is one it can learn: a PIN of six digits or more, a
  dictionary password, a current one-time code. A long random value, such as
  a generated API key, is not practically at risk. This needs a live grant
  for a command or for a request header; a grant to fill a login does not
  allow it. The log shows a use of the item, not the guesses.
- **`env` mode is the weakest.** The command you approve receives the real
  value and can print, store or send it. Approve only command lines you would
  type yourself, and read a "for N days" rule as "this exact command, in this
  folder, without asking, until then".
- **A command is checked as far as its own line goes.** Rowel compares the
  folder, the program, the interpreter its `#!` line names when it is a
  script, and the files named on the line. It does not check what
  those load (an imported module, the `package.json` script behind `npm run`,
  a Makefile, a script inside `sh -c '…'`), which other programs they start,
  or the environment variables the agent sets, such as `NODE_OPTIONS`,
  `PYTHONPATH` or `PATH`. An agent that can edit your project can change all
  of those. For a script that will hold a real key, prefer one that does its
  work itself, and be sparing with "for N days" on `npm run` and `make`.
- **A secret sent as data is the API's to keep.** In the body of a request
  the value is data: an endpoint that stores or relays what it is sent (a
  mail, a message, a gist, a webhook) can hand it to someone else. Approve a
  body grant only for an endpoint that takes the secret itself, such as a
  token exchange. A header is read as the caller's credential, which is why a
  header grant puts nothing in the body; an API that forwards request headers
  somewhere else is the one way around that, and a reason to approve only
  hosts you know.
- **A minted token is a credential while it lasts.** A `token` grant keeps
  the refresh token in Rowel, but the access token it sends is good at the
  API until it expires, whatever happens to the grant; Rowel does not revoke
  it. A provider that rotates refresh tokens has already spent the old one
  when Rowel saves the new one, so if saving fails the item's key no longer
  works and has to be replaced. The same goes for an edit of the item left
  open while a token is minted and saved afterwards, which puts the old key
  back, and for a second device that mints before it has synced, with a
  provider that revokes everything when a spent refresh token is used again.
- **The redactor is a safety net, not a guarantee.** It catches the value
  printed as is or in the common encodings (base64, percent-encoding, JSON
  escaping). A value hashed, truncated, split or shown as pixels passes, and
  values shorter than six bytes are never matched. It holds back the last
  bytes of output, one fewer than the longest form of a value, until more
  comes or the command ends, so streamed output trails a little; a whole
  line goes out at once, unless a value holds a newline.
- **A logged-in session is a session.** Rowel signs the agent's browser out of
  the site when the grant ends. While the grant is live, an agent that controls
  the browser can use the session like any logged-in user.
- **Same-user processes.** Another program running as you can lift the
  extension's or the command line tool's keys and use them in their name.
  What that gets it depends on the key. With the key of an extension you did
  not mark **Used by an AI agent**, it can ask for any login by its site's
  address while Rowel is unlocked and **Fill logins in your browser** is on,
  and gets the password and the one-time code with no dialog and no grant,
  from every lockbox that extension fills from. With the key of an extension
  you did mark, or the key `rowel mcp` uses, it can only ask, and the dialog
  and the rules decide. With the key `rowel run` and `rowel proxy` use, it
  gets the value a live grant covers, if it has that grant's id. An agent with a shell is such a program too.
  On macOS the command line tool's keys are keychain items, and another
  program reading them makes macOS prompt you; Windows's Credential Manager
  hands them to any program running as you without asking, and on Linux they are files readable by you
  ([details](./cli.md#the-keys)).

On a machine with no desktop, the same broker runs from the command line as
`rowel serve`, unlocked from a terminal or a key file, with standing rules in
a config file and asks answered by `rowel approve`; see
[`docs/serve.md`](./serve.md). The Rowel Server is a separate product, not
part of this repository: the app and the command line connect to one over
the API in [`docs/server-api.md`](./server-api.md). Not in this release: connecting to a server from the phone, approvals pushed to a phone,
key rotation and offboarding at the server, tokens minted any other way
than from an OAuth refresh token (client credentials, cloud credentials, app
installation tokens), and agents in remote browsers.
