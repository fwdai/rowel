import { useMemo } from 'react'
import type { EntryMeta } from '@/api/types'
import { useUi, useVault } from '@/store'
import { issueRows, reuseClusters } from '@/health/rows'

const NONE: EntryMeta[][] = []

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

  return useMemo(() => {
    if (!health || !audit) return NONE
    if (filter === 'reused') return reuseClusters(items, audit)
    const rows = issueRows(items, audit, filter)
    return rows.length > 0 ? [rows] : NONE
  }, [health, audit, items, filter])
}
