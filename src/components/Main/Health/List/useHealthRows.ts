import type { Audit } from '@/api/tools'
import type { EntryMeta } from '@/api/types'
import { useUi, useVault } from '@/store'
import { issueRows, reuseClusters, type HealthFilter } from '@/health/rows'

const NONE: EntryMeta[][] = []

// The rows for one list, audit and filter, worked out once however many hooks
// ask: `useVisibleEntries` is mounted by the list, its keys and the empty
// states together. Weakly keyed on the list, so it holds nothing past it.
const derived = new WeakMap<
  readonly EntryMeta[],
  { audit: Audit; filter: HealthFilter; runs: EntryMeta[][] }
>()

const derive = (items: readonly EntryMeta[], audit: Audit, filter: HealthFilter) => {
  if (filter === 'reused') return reuseClusters(items, audit)
  const rows = issueRows(items, audit, filter)
  return rows.length > 0 ? [rows] : NONE
}

const runsOf = (items: readonly EntryMeta[], audit: Audit, filter: HealthFilter) => {
  const last = derived.get(items)
  if (last && last.audit === audit && last.filter === filter) return last.runs
  const runs = derive(items, audit, filter)
  derived.set(items, { audit, filter, runs })
  return runs
}

/**
 * The Health list's rows as it draws them, in runs: one run per shared
 * password under Reused, a single run under every other filter, none when
 * there is nothing to list — or when Health is not the view, so the other
 * views pay nothing for it. `useVisibleEntries` flattens these for the
 * keyboard, so the arrows walk the rows in the order they are drawn.
 */
export const useHealthRows = (): EntryMeta[][] => {
  const health = useUi(state => state.view === 'health')
  const filter = useUi(state => state.healthFilter)
  const audit = useVault(state => state.audit)
  const items = useVault(state => state.items)

  return health && audit ? runsOf(items, audit, filter) : NONE
}
