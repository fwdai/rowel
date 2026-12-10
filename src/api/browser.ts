import { call } from './client'

/**
 * The browser extension host (desktop only): Rowel speaks the KeePassXC-Browser
 * protocol, so its own extension, and the stock KeePassXC one, fill logins from
 * the vault. Every command that changes something answers with the whole
 * status as it now stands, so Settings redraws from what Rust says rather than
 * from a guess.
 */
export interface BrowserStatus {
  enabled: boolean
  /** Whether the host also registers under KeePassXC's name, for the stock extension. */
  keepassxcCompat: boolean
  /** Agents through the extension: the switch, and the grant dialog's default. */
  agents: AgentsSettings
  /**
   * Every browser Rust knows how to register with. `detected` is its profile
   * directory being there; `installed` is Rowel's own manifest, which is
   * written on enabling and only for a detected browser; `conflict` — only
   * ever set with `keepassxcCompat` on — is KeePassXC's name there already
   * held by KeePassXC itself, which Rowel leaves alone.
   */
  browsers: {
    id: string
    label: string
    detected: boolean
    installed: boolean
    conflict: boolean
  }[]
  /**
   * The clients let into the open vault — browser extensions and agents — by
   * the name they were given. Each vault keeps its own list.
   */
  clients: BrowserClient[]
}

/** What a client is, which decides what it may ask for: an extension fills, an agent asks for grants. */
export type ClientKind = 'extension' | 'agent' | 'sidecar'

/**
 * A client let into the open vault: the name the user gave it, its public
 * key, what it is, and — for an agent — what it said it runs on
 * (`claude-code`, `codex`, `cursor`, …). A row from before kinds reads as an
 * extension let in at time zero.
 */
export interface BrowserClient {
  name: string
  key: string
  kind: ClientKind
  platform?: string
  createdAtMs: number
  lastSeenAtMs?: number
  /**
   * An extension the user marked as being in a browser an AI agent drives:
   * every fill it asks for is a grant, whatever its own agent mode says.
   */
  drivenByAgent?: boolean
}

/**
 * Whether a fill in agent mode may be a grant at all — off by default, and so
 * is agent access on every lockbox — and what "allow for N days" starts at.
 */
export interface AgentsSettings {
  enabled: boolean
  defaultStandingDays: number
}

/** The range a standing rule's length is held to, here and in Rust. */
export const MIN_STANDING_DAYS = 1
export const MAX_STANDING_DAYS = 90

export const browserStatus = (): Promise<BrowserStatus> => call('browser_status')

export const browserSetEnabled = (enabled: boolean): Promise<BrowserStatus> =>
  call('browser_set_enabled', { enabled })

export const browserSetKeepassxcCompat = (enabled: boolean): Promise<BrowserStatus> =>
  call('browser_set_keepassxc_compat', { enabled })

/** Turn agents on or off. Off ends every grant that is up. */
export const browserSetAgentsEnabled = (enabled: boolean): Promise<BrowserStatus> =>
  call('browser_set_agents_enabled', { enabled })

/** The grant dialog's default for "allow for N days"; Rust refuses outside 1–90. */
export const browserSetAgentsStandingDays = (days: number): Promise<BrowserStatus> =>
  call('browser_set_agents_standing_days', { days })

/**
 * How long Rust holds an `associate`, a passkey or a grant ask open for the
 * user (its `CONSENT_TIMEOUT`). Each dialog closes itself on the same clock,
 * so one left up is never answering an ask that has already been given up on.
 */
export const ASSOCIATE_TIMEOUT_MS = 60_000

/**
 * A client asking to connect: this ask's own `id`, its identification public
 * key, what it says it is, and — for an agent — the platform it runs on, for
 * the dialog to name it by.
 */
export interface AssociateAsk {
  id: string
  key: string
  kind: ClientKind
  platform?: string
}

/**
 * Answer the `browser:associate` ask `id`: the name to remember the client by
 * and, for an extension, whether an AI agent drives that browser — or a null
 * name to refuse. Rust honours it only for the ask up under that id — not for
 * the same client's next ask, which has an id of its own.
 */
export const browserRespond = (
  id: string,
  name: string | null,
  drivenByAgent = false
): Promise<void> => call('browser_respond', { id, name, drivenByAgent })

/** Mark a connected extension as one in a browser an AI agent drives, or not. */
export const browserSetDrivenByAgent = (key: string, driven: boolean): Promise<BrowserStatus> =>
  call('browser_set_driven_by_agent', { key, driven })

export const browserForgetClient = (key: string): Promise<BrowserStatus> =>
  call('browser_forget_client', { key })

/**
 * An account a sign-in could be as: one passkey the vault holds for the site,
 * and when it was added (RFC3339, when known), which is what tells two
 * passkeys a site named alike apart.
 */
export interface PasskeyAccount {
  userName: string
  userDisplayName: string
  createdAt?: string
}

/**
 * A page asking, through the extension, to create a passkey (`register`) or to
 * sign in with one (`get`). `rpId` is the site the passkey is for, `origin` the
 * page that asked; the account names come with a registration, as the site
 * gave them, and a sign-in lists the `accounts` the vault could sign in as,
 * newest first — the answer picks one by its place in the list.
 */
export interface PasskeyAsk {
  /** Names this ask; the answer carries it, and Rust honours it for this ask alone. */
  id: string
  kind: 'register' | 'get'
  rpId: string
  origin: string
  userName?: string
  userDisplayName?: string
  accounts?: PasskeyAccount[]
  /** The extension the ceremony came in through, by the name the user gave it. */
  requestedBy: { kind: ClientKind; name: string }
}

/** One of the items an agent may be given: nothing secret. */
export interface GrantCandidate {
  id: string
  title: string
  username?: string | null
}

/**
 * How a secret is put to use without being handed over. `header` and `body`
 * are two places in an HTTP request, and a grant for one never covers the
 * other: an API reads a header as the caller's credential, and takes a body
 * as data it may keep or pass on.
 */
export type GrantMode = 'fill' | 'passkey' | 'header' | 'body' | 'token' | 'env'

/**
 * Where a grant would let the item be used, as the dialog names it: the site
 * for a fill (its origin, never the page's path), the request pattern the
 * agent wrote for a header or a body (`methods` empty is any), the full
 * command line for `env` — shown verbatim, since it is the one process the
 * value goes to.
 */
export type AskTarget =
  | { kind: 'origin'; origin: string }
  | { kind: 'http'; host: string; path: string; methods: string[] }
  | { kind: 'command'; line: string }

/**
 * A client asking to use an item somewhere: the extension in agent mode, an
 * agent that wants the extension to log it in, or an agent or sidecar that
 * wants a secret in a request's header or body or a command's environment.
 * `clientName` is what the user called it (or its key's two ends),
 * `clientKind` what it is, `targets` where (the request's own), `mode` how,
 * `candidates` the items the policy admits — the dialog picks one. An agent
 * may say why (`reason`: its own words, shown as text and never acted on);
 * `endsSession` is the sign-out notice: when a fill grant ends, the site's
 * cookies go with it in the browser that filled, whichever client asked.
 * `stepUp` asks are the ones a yes alone does not settle: `verify` says
 * whether Rust will run the biometric prompt or needs the master password
 * sent with the answer.
 */
export interface AgentGrantAsk {
  /** Names this ask; the answer carries it, and Rust honours it for this ask alone. */
  id: string
  clientName: string
  clientKind: ClientKind
  targets: AskTarget[]
  mode: GrantMode
  reason?: string
  endsSession: boolean
  stepUp: boolean
  verify?: 'biometric' | 'password'
  candidates: GrantCandidate[]
  defaultStandingDays: number
  /**
   * Present when the request named a run: the dialog offers "for this run",
   * which lets further requests the client marks as the same run through for
   * at most this many hours. The run is the client's own word, so the hours
   * are what bound it.
   */
  runHours?: number
  /**
   * The tenant's name when the ask was routed here by a Rowel Server rather
   * than put by a local client: the agent runs against an org lockbox, and
   * this app is the member's approval device. Nothing is filled here, so no
   * session ends when such a grant does.
   */
  server?: string
}

/**
 * The yes to a grant ask: which candidate, and how long it lasts — for "allow
 * for N days", how many, which writes a standing rule for this client, this
 * login and this site; for "allow for this run", `forRun`. Neither is this
 * once.
 */
export interface GrantAnswer {
  itemId: string
  standingDays: number | null
  forRun: boolean
}

/**
 * A card or an address the person may pick for a page's form, as Rust lists
 * it: the item's title, and for a card its network and last four digits —
 * never a value the form would be filled with.
 */
export interface FillCandidate {
  id: string
  title: string
  cardBrand?: string
  last4?: string
}

/**
 * A page asking, through the extension, for a card or an address for its
 * form. `origin` is the page's, `candidates` the open lockbox's items of that
 * kind (none is an answer too: the dialog says so). A card's ask is a
 * `stepUp` one, and `verify` says whether Rust runs the biometric prompt or
 * needs the master password sent with the answer.
 */
export interface FillAsk {
  /** Names this ask; the answer carries it, and Rust honours it for this ask alone. */
  id: string
  kind: 'card' | 'address'
  origin: string
  /** The extension the ask came in through, by the name the user gave it. */
  requestedBy: { kind: ClientKind; name: string }
  candidates: FillCandidate[]
  stepUp: boolean
  verify?: 'biometric' | 'password'
}

/**
 * The one decision the extension host has put to the user: an extension
 * asking to connect (`key` is its identification public key), a page's
 * passkey ceremony, an agent's grant, or a page's card or address. Rust holds
 * one at a time, in one slot, whichever kind.
 */
export type BrowserConsent =
  | { kind: 'associate'; ask: AssociateAsk }
  | { kind: 'passkey'; ask: PasskeyAsk }
  | { kind: 'grant'; ask: AgentGrantAsk }
  | { kind: 'fill'; ask: FillAsk }

/**
 * Answer the `browser:fill` ask `id`: the item picked, or null to refuse.
 * For a card Rust verifies the person before the yes counts — the biometric
 * prompt, or `password` where the device has none — and a check that fails
 * rejects here and leaves the ask up, for the dialog to say so and the person
 * to try again. Rust honours the answer only for the ask up under that id.
 */
export const browserFillRespond = (
  id: string,
  itemId: string | null,
  password?: string
): Promise<void> => call('browser_fill_respond', { id, itemId, password })

/**
 * Answer the `browser:passkey` ask `id`, with which of its accounts a sign-in
 * is as (the first when unsaid). Rust honours it only for the ask up under
 * that id.
 */
export const browserPasskeyRespond = (
  id: string,
  allow: boolean,
  account?: number
): Promise<void> => call('browser_passkey_respond', { id, allow, account })

/** How the biometric unlock a `browser:unlock` asked for ended. */
export type BrowserUnlockOutcome = 'unlocked' | 'cancelled' | 'failed'

/**
 * Answer the `browser:unlock` ask `id`. Rust brings the window forward for
 * anything but `unlocked`, and honours the answer only for the ask standing
 * under that id.
 */
export const browserUnlockFinished = (id: string, outcome: BrowserUnlockOutcome): Promise<void> =>
  call('browser_unlock_finished', { id, outcome })

/**
 * Answer the `agent:grant` ask `id`: the pick, or null to refuse. For a
 * step-up ask Rust verifies the person before the yes counts — the biometric
 * prompt, or `password` where the device has none — and a verification that
 * fails rejects here and leaves the ask up, for the dialog to say so and the
 * person to try again. Rust honours the answer only for the ask up under
 * that id.
 */
export const agentGrantRespond = (
  id: string,
  answer: GrantAnswer | null,
  password?: string
): Promise<void> => call('agent_grant_respond', { id, answer, password })

/**
 * A standing rule the user wrote from the grant dialog, as Settings lists it.
 * `target` is where it applies as text — an origin, `METHOD host/path`, a
 * command line — and `mode` what for; `origin` stays beside them for the
 * fill rows that predate secret grants.
 */
export interface AgentRule {
  id: string
  clientKey: string
  clientName: string
  itemId: string | null
  itemTitle: string | null
  origin: string | null
  target: string | null
  mode: GrantMode
  /** Unix ms; null is until removed. */
  expiresAtMs: number | null
  createdAtMs: number
}

/** A grant Rust still holds: active, or ended within the hour. */
export interface AgentGrant {
  id: string
  clientKey: string
  clientName: string
  itemId: string | null
  itemTitle: string | null
  origin: string | null
  target: string | null
  mode: GrantMode
  state: 'pending' | 'active' | 'spent' | 'expired' | 'revoked' | 'denied'
  expiresAtMs: number
  uses: number
}

export const agentRules = (): Promise<AgentRule[]> => call('agent_rules')
export const agentGrants = (): Promise<AgentGrant[]> => call('agent_grants')
export const agentRevokeRule = (id: string): Promise<void> => call('agent_revoke_rule', { id })
export const agentEndGrant = (id: string): Promise<void> => call('agent_end_grant', { id })

/** The agent half of Settings › Health: the last 7 days, and what has gone stale. */
export interface AgentActivity {
  /** Rows of the last 7 days whose event is used, denied or exposed, newest first, at most 200 of each event. */
  events: AgentEvent[]
  /** Standing rules written more than 30 days ago and still in force. */
  staleRules: AgentRule[]
  /** Clients last seen 90 days ago or more (a client never seen counts from when it was let in). */
  idleClients: BrowserClient[]
}

export type AgentEventKind = 'used' | 'denied' | 'exposed'
export type ActorKind = 'human' | 'extension' | 'agent' | 'sidecar' | 'policy' | 'server'

/** One row of the audit log as Settings › Health shows it: who did what with which item, where, and how it went. */
export interface AgentEvent {
  id: string
  tsMs: number
  writerId: string
  /** Whether this device wrote the row. */
  thisDevice: boolean
  event: AgentEventKind
  actorKind: ActorKind
  actorName: string | null
  runId: string | null
  grantId: string | null
  itemId: string | null
  /** The item's title in the open lockbox; null when the item is gone. */
  itemTitle: string | null
  /** scheme+host+path of a page, host/path of a request, or a command line; never a query string or a user name. */
  target: string | null
  mode: GrantMode | null
  approval: 'auto' | 'ask' | 'step_up' | null
  /** detail.reason of a denied or exposed row (no_target, lockbox, no_rule, no_candidates, item, user, timeout, exposure); null otherwise. */
  reason: string | null
}

/** Every writer's chain walked in seq order; the first row that does not hold, if any. */
export interface AuditVerification {
  /** Every writer's chain verified. */
  ok: boolean
  writers: WriterChain[]
}

export type ChainBreak = 'writer' | 'fork' | 'gap' | 'prevHash' | 'hash'

export interface WriterChain {
  writerId: string
  thisDevice: boolean
  rows: number
  firstSeq: number
  lastSeq: number
  /** The first break walking the chain in seq order; null when the chain verifies. */
  break: { seq: number; reason: ChainBreak } | null
}

/** Both reject while the vault is locked, as `agentRules` does. */
export const auditAgentActivity = (): Promise<AgentActivity> => call('audit_agent_activity')
export const auditVerify = (): Promise<AuditVerification> => call('audit_verify')

/**
 * The command line tool (`rowel-cli`) as Rust finds it: `bundled` is the
 * binary agents can be pointed at when this build ships one (a release does;
 * a dev build only after `cargo build -p rowel-cli`) — beside the app, or for
 * an AppImage the copy the app keeps out of its mount; `installed` the
 * `rowel` command on the PATH when one is in place (a link on macOS and
 * Linux, a copy on Windows); `installDir` where it goes or is, and `onPath`
 * whether that directory is on the PATH a new terminal gets. Desktop only.
 */
export interface CliStatus {
  bundled: string | null
  installed: string | null
  installDir: string | null
  onPath: boolean
}

export const cliStatus = (): Promise<CliStatus> => call('cli_status')

/**
 * Put the bundled tool on the PATH as `rowel`. Rust refuses with the reason
 * when nothing is bundled, or when the name is taken by something that is not
 * ours.
 */
export const cliInstall = (): Promise<CliStatus> => call('cli_install')

/** Take `rowel` off the PATH again; whatever else has the name stays. */
export const cliUninstall = (): Promise<CliStatus> => call('cli_uninstall')

/**
 * An agent Rust knows how to connect to the command line tool's MCP
 * server: `detected` when it is on this machine, `connected` when its own
 * config lists the server. Desktop only.
 */
export interface LocalAgent {
  id: string
  label: string
  detected: boolean
  connected: boolean
}

export const localAgentsStatus = (): Promise<LocalAgent[]> => call('local_agents_status')

/**
 * Register the MCP server with the agent `id`, through the agent's own
 * command line where it has one. Rust refuses with the reason when this build
 * carries no tool or the agent would not take it. Answers every agent's
 * status after.
 */
export const localAgentConnect = (id: string): Promise<LocalAgent[]> =>
  call('local_agent_connect', { id })

/** Take the MCP server away from the agent `id` again. */
export const localAgentDisconnect = (id: string): Promise<LocalAgent[]> =>
  call('local_agent_disconnect', { id })
