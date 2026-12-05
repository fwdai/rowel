import { useMemo } from 'react'
import type { EntryMeta } from '@/api/types'
import { usePrefs, useUi, useVault } from '@/store'
import { issueRows, reuseClusters } from '@/health/rows'

/**
 * The Health list's rows as it draws them, in runs: one run per shared
 * password under Reused, a single run under every other filter, none when
 * there is nothing to list. Breaches are not listed while monitoring is off —
 * the list asks to turn it on instead — even over an audit that ran while it
 * was on. `useVisibleEntries` flattens these for the keyboard, so the arrows
 * walk the rows in the order they are drawn.
 */
export const useHealthRows = (): EntryMeta[][] => {
  const filter = useUi(state => state.healthFilter)
  const audit = useVault(state => state.audit)
  const items = useVault(state => state.items)
  const monitoring = usePrefs(state => state.breachCheck)

  return useMemo(() => {
    if (!audit || (filter === 'breached' && !monitoring)) return []
    if (filter === 'reused') return reuseClusters(items, audit)
    const rows = issueRows(items, audit, filter)
    return rows.length > 0 ? [rows] : []
  }, [filter, audit, items, monitoring])
}
