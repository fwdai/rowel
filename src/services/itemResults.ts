import type { EntryMeta } from '@/api/types'
import type { TKey } from '@/i18n'
import { byRecency, byTitle } from '@/components/Main/Body/List/order'
import { searchEntries, searchIndex, type SearchIndex } from './entries'

/**
 * Items as a search surface outside the list offers them — the quick window
 * and the ⌘K palette — in titled runs, best first. A plain function of the
 * rows it is handed, so it searches whatever lockbox those came from.
 */
export interface ItemSection {
  id: 'favorites' | 'recent' | 'matches'
  /** Untranslated; the caller's `t` names the run. */
  label: TKey
  entries: EntryMeta[]
}

// How many rows a run holds: enough to scroll a little, few enough that every
// one is a key press or two away.
export const SECTION_LIMIT = 12

/**
 * With nothing typed, the starred items A–Z (where they stay put, so a hand
 * learns them) and then the rest by when they last changed. With a query, the
 * list search's own fuzzy ranking over title, site, username and tags. Pass the
 * `index` when the same rows are searched keystroke after keystroke.
 */
export const itemSections = (
  entries: EntryMeta[],
  query: string,
  { index, limit = SECTION_LIMIT }: { index?: SearchIndex; limit?: number } = {}
): ItemSection[] => {
  const typed = query.trim()
  const sections: ItemSection[] = typed
    ? [
        {
          id: 'matches',
          label: 'Items',
          entries: searchEntries(index ?? searchIndex(entries), typed).slice(0, limit)
        }
      ]
    : [
        {
          id: 'favorites',
          label: 'Favorites',
          entries: byTitle(entries.filter(entry => entry.favorite)).slice(0, limit)
        },
        {
          id: 'recent',
          label: 'Recently edited',
          entries: byRecency(entries.filter(entry => !entry.favorite)).slice(0, limit)
        }
      ]
  return sections.filter(section => section.entries.length > 0)
}
