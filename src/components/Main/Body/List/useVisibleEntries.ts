import { useMemo } from 'react'
import type { EntryMeta, EntryType } from '@/api/types'
import { useUi, useVault, usePrefs, type SortMode } from '@/store'
import { scopeEntries, searchIndex, searchEntries } from '@/services/entries'
import { useHealthRows } from '@/components/Main/Health/List/useHealthRows'
import { byTitle, byRecency, byCreated, byKind } from './order'

/**
 * `compute`, run once for all the components that ask it about the same rows
 * in one render. The last answer is kept per array and weakly, so a locked
 * vault's rows are not held on to here.
 */
const shared = <A extends unknown[], R>(compute: (rows: EntryMeta[], ...args: A) => R) => {
  const answers = new WeakMap<EntryMeta[], { args: A; result: R }>()
  return (rows: EntryMeta[], ...args: A): R => {
    const last = answers.get(rows)
    if (last?.args.every((arg, i) => arg === args[i])) return last.result
    const result = compute(rows, ...args)
    answers.set(rows, { args, result })
    return result
  }
}

const favoritesOf = shared(rows => rows.filter(entry => entry.favorite))

const scopedOf = shared((rows, type: EntryType | null, tag: string | null) =>
  scopeEntries(rows, { type, tag })
)

// One index per set of rows, searched on every keystroke: rebuilt when the
// rows or the scope change, not when the query does.
const indexOf = shared(rows => searchIndex(rows))

const visibleOf = shared((scoped, query: string, sort: SortMode) => {
  // A query comes back ranked by relevance; re-sorting it would throw the
  // ranking away and bury the closest match under whatever is newest.
  if (query) return searchEntries(indexOf(scoped), query)
  return byKind(
    sort === 'alpha' ? byTitle(scoped) : sort === 'created' ? byCreated(scoped) : byRecency(scoped)
  )
})

/**
 * The rows the current view is *about*, before search and the kind scope.
 *
 * One definition for all the item views, so a view is only ever a different
 * source array — never a second filter path. Everything downstream (the list,
 * the empty states) reads the vault through here. Tags reads the whole vault:
 * a tag gathers items from across it, not from one view.
 */
export const useRows = (): EntryMeta[] => {
  const view = useUi(state => state.view)
  const items = useVault(state => state.items)
  const archive = useVault(state => state.archive)

  if (view === 'archive') return archive
  if (view === 'favorites') return favoritesOf(items)
  return items
}

// Search results come ranked, so they are never sectioned.
export const useGrouped = (): boolean => {
  const query = useUi(state => state.query)
  return !query.trim()
}

// The rows the list shows, sectioned by kind here so the keyboard walks them
// in the order they are drawn. Shared: the whole column reads it. Health
// lists its rows by what is wrong with them rather than by any of this, and
// they come from its own list (`useHealthRows`).
export const useVisibleEntries = () => {
  const health = useUi(state => state.view === 'health')
  const runs = useHealthRows()
  const type = useUi(state => state.filterType)
  // A tag narrows the Tags view and nothing else — `setView` already drops it
  // on the way out, and this is what makes the other views immune regardless.
  const tag = useUi(state => (state.view === 'tags' ? state.filterTag : null))
  const query = useUi(state => state.query.trim())
  const sort = usePrefs(state => state.sort)
  const rows = useRows()

  const healthRows = useMemo(() => runs.flat(), [runs])

  return health ? healthRows : visibleOf(scopedOf(rows, type, tag), query, sort)
}
