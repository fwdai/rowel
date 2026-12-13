import { useMemo } from 'react'
import type { EntryMeta } from '@/api/types'
import { useUi, useVault } from '@/store'
import { searchEntries, searchIndex } from '@/services/entries'
import { issueRows, reuseClusters } from '@/health/rows'

const NONE: EntryMeta[][] = []

/**
 * The Health list's rows as it draws them, in runs: one run per shared
 * password under Reused, a single run under every other filter, none when
 * there is nothing to list — or when Health is not the view, so the other
 * views pay nothing for it. `useVisibleEntries` flattens these for the
 * keyboard, so the arrows walk the rows in the order they are drawn.
 *
 * The search field narrows them as it narrows every list, but leaves them in
 * their own order: the list is read most urgent first, and a cluster keeps
 * whichever of its members match.
 */
export const useHealthRows = (): EntryMeta[][] => {
  const health = useUi(state => state.view === 'health')
  const filter = useUi(state => state.healthFilter)
  const query = useUi(state => state.query.trim())
  const audit = useVault(state => state.audit)
  const items = useVault(state => state.items)

  const runs = useMemo(() => {
    if (!health || !audit || filter === 'files') return NONE
    return filter === 'reused' ? reuseClusters(items, audit) : [issueRows(items, audit, filter)]
  }, [health, audit, items, filter])

  return useMemo(() => {
    if (!query) return runs.filter(run => run.length > 0)
    const found = new Set(searchEntries(searchIndex(runs.flat()), query).map(entry => entry.id))
    return runs.map(run => run.filter(entry => found.has(entry.id))).filter(run => run.length > 0)
  }, [runs, query])
}
