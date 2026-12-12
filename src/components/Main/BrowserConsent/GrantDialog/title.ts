import type { TFunction } from 'i18next'
import type { AgentGrantAsk } from '@/api/browser'

/**
 * The dialog's title: who asks to put the item where, in the mode's own
 * terms — a value given to a command, sent in a request's header, a token
 * sent there in its place, sent as data in a request's body, or a login
 * filled — with `target` as `targetText` names the place. An SSH signature is
 * named by what it is for and the key that makes it; who asks is said under
 * the title (`Target`).
 */
export const grantTitle = (t: TFunction, ask: AgentGrantAsk, target: string): string => {
  const client = ask.clientName
  switch (ask.mode) {
    case 'env':
      return t('{{client}} wants to give a secret to a command', { client })
    case 'header':
      return t('{{client}} wants to send a secret in requests to {{target}}', { client, target })
    case 'token':
      return t('{{client}} wants to send a token in requests to {{target}}', { client, target })
    case 'body':
      return t('{{client}} wants to send a secret as data to {{target}}', { client, target })
    case 'sign':
      return signTitle(t, ask)
    default:
      return ask.clientKind !== 'extension'
        ? t('{{client}} wants to log into {{origin}}', { client, origin: target })
        : t('{{client}} wants to use a login on {{origin}}', { client, origin: target })
  }
}

const signTitle = (t: TFunction, ask: AgentGrantAsk): string => {
  const key = ask.candidates[0]?.title || t('Untitled')
  const target = ask.targets[0]
  switch (target?.kind) {
    case 'sshLogin':
      return t('Sign in to {{host}} as {{user}} with {{key}}', {
        host: target.host,
        user: target.user,
        key
      })
    case 'sshNamespace':
      return target.namespace === 'git'
        ? t('Sign a git commit with {{key}}', { key })
        : t('Sign for {{namespace}} with {{key}}', { namespace: target.namespace, key })
    default:
      return t('Sign with {{key}}', { key })
  }
}
