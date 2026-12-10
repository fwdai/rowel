import { useEffect, useMemo } from 'react'
import type { LockboxEntry } from '@/api/across'
import type { Workspace } from '@/api/types'
import { loadOtherLockboxes, selectWorkspaces, useAcross, useApp, useUi } from '@/store'
import { scopeEntries, searchEntries, searchIndex } from '@/services/entries'

export interface LockboxMatches {
  lockbox: Workspace
  entries: LockboxEntry[]
}

/**
 * What the search finds in the lockboxes that are not open: a run of rows per
 * lockbox, in the order the lockboxes are listed, each ranked as the open
 * one's are and narrowed by the same kind. All Items is the only view that
 * reaches past the open lockbox; the others are views of it. A query is what
 * reads the other lockboxes' rows (`loadOtherLockboxes`), and reads them again
 * while none are held: after a drop, and when a sync starts or ends, since a
 * sync in flight is what turns a read away.
 */
export const useOtherMatches = (): LockboxMatches[] => {
  const query = useUi(state => (state.view === 'items' ? state.query.trim() : ''))
  const type = useUi(state => state.filterType)
  const entries = useAcross(state => state.entries)
  const drops = useAcross(state => state.drops)
  const syncing = useApp(state => state.sync.inProgress)
  const lockboxes = useApp(selectWorkspaces)

  useEffect(() => {
    if (query && entries === null) loadOtherLockboxes()
  }, [query, entries, drops, syncing])

  // Built once per set of rows and kind, as the open lockbox's index is.
  const index = useMemo(
    () => searchIndex(scopeEntries(entries ?? [], { type, tag: null })),
    [entries, type]
  )

  return useMemo(() => {
    if (!query) return []
    const found = searchEntries(index, query)
    return lockboxes.flatMap(lockbox => {
      const matches = found.filter(entry => entry.workspaceId === lockbox.id)
      return matches.length > 0 ? [{ lockbox, entries: matches }] : []
    })
  }, [index, query, lockboxes])
}
