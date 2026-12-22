import type { BrowserClient, ClientKind } from '@/api/browser'
import type { TKey } from '@/i18n'

/**
 * The platforms an agent may say it runs on (`hello.platform`), by the name
 * their makers spell them. Product names are never translated; a platform not
 * named here is shown as the agent spelled it, which is what the user will
 * recognise.
 */
const PLATFORMS: Record<string, string> = {
  'claude-code': 'Claude Code',
  codex: 'Codex',
  cursor: 'Cursor',
  'browser-use': 'Browser Use',
  cli: 'Rowel CLI'
}

export const platformLabel = (platform: string | undefined): string | undefined =>
  platform ? (PLATFORMS[platform] ?? platform) : undefined

/** What to call a client of each kind, untranslated — call sites wrap it in `t()`. */
export const CLIENT_KIND_LABEL: Record<ClientKind, TKey> = {
  extension: 'Browser extension',
  agent: 'Agent',
  sidecar: 'Command line tool'
}

/**
 * What to call the client `client`, untranslated. A command line tool the
 * app has not enrolled is given no values, which leaves it what an agent is:
 * one let in at the dialog before the app enrolled its own.
 */
export const clientKindLabel = (client: Pick<BrowserClient, 'kind' | 'enrolled'>): TKey =>
  CLIENT_KIND_LABEL[client.kind === 'sidecar' && !client.enrolled ? 'agent' : client.kind]
