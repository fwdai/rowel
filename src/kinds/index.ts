import type { Entry, EntryType } from '@/api/types'
import type { TKey } from '@/i18n'
import type { Kind, KindLook } from './types'
import login from './login'
import card from './card'
import note from './note'
import identity from './identity'
import ssh from './ssh'
import apikey from './apikey'
import env from './env'
import custom from './custom'
import unknown from './unknown'
import { isKnownKind } from './known'

export type { Kind, KindLook, Glyph } from './types'
export { isKnownKind }

/**
 * Every kind of secret the vault holds, in display order (pickers, filter
 * chips, the rail). This list plus one `Kind` object is the whole contract:
 * nothing else in the app enumerates the types.
 */
export const KINDS: Kind[] = [login, card, note, identity, ssh, apikey, env, custom]

const BY_TYPE: Record<EntryType, Kind> = {
  login,
  card,
  note,
  identity,
  ssh,
  apikey,
  env,
  custom
}

/**
 * A kind, by its type. A row's type may be one this build does not know, so
 * for a row this answers only what names the item (`KindLook`) — `unknown`'s
 * neutral words and glyph where the kind is not one of `KINDS` — and anything
 * more takes `isKnownKind` first.
 */
export function kindOf(type: EntryType): Kind
export function kindOf(type: string): KindLook
export function kindOf(type: string): KindLook {
  return isKnownKind(type) ? BY_TYPE[type] : unknown
}

/**
 * An entry as the webview's types describe it, from one as Rust sends it.
 *
 * Every text field on Rust's `Entry` is an `Option<String>` that is left off
 * the wire when unset, so a login saved without an email arrives with no
 * `email` key at all — where `LoginEntry` promises a string. The kind's empty
 * draft is the list of what that kind is supposed to carry, so it fills the
 * blanks and the rest of the app can read `entry.email.length` as typed.
 * `api/contract.test.ts` checks the drafts cover every field Rust may omit.
 * An entry of a kind this build does not know has no draft, and is left as it
 * came.
 */
export const completeEntry = (entry: Entry): Entry =>
  isKnownKind(entry.type) ? ({ ...kindOf(entry.type).defaults, ...entry } as Entry) : entry

/**
 * "Add a login" / "Add a credit card": the create action, named after the kind
 * it creates. The editor sheet, the empty panes and any future surface phrase
 * it identically, so the wording lives with the registry it comes from instead
 * of drifting into a different per-surface literal on every screen.
 *
 * Returns the key, not the string — the caller has a `t` and re-renders with it.
 */
export const addLabel = (type: EntryType): TKey => kindOf(type).addLabel
