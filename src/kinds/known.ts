import type { EntryType } from '@/api/types'

// Every type this build has a kind for, apart from the kinds themselves, so a
// layer under the components (the store) can ask without loading one. A record
// over `EntryType`, like `BY_TYPE` in `kinds/index`, so the two cannot drift.
const KNOWN: Record<EntryType, true> = {
  login: true,
  card: true,
  note: true,
  identity: true,
  ssh: true,
  apikey: true,
  env: true,
  custom: true
}

/**
 * Whether this build knows the kind. A row may name one it does not — one a
 * newer build wrote — and that item is listed by its title and opens to a pane
 * that asks for an update: nothing reveals, edits, copies or shares it.
 */
export const isKnownKind = (type: string): type is EntryType =>
  Object.prototype.hasOwnProperty.call(KNOWN, type)
