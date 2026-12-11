import { useTranslation } from 'react-i18next'
import type { EntryMeta } from '@/api/types'
import Search from './Search'
import Unlock from './Unlock'
import { useQuick } from './store'
import { useQuickWindow } from './useQuickWindow'

// What the search is given until the rows of this showing are read.
const NONE: EntryMeta[] = []

/**
 * The quick window: a small search over the open lockbox, put up over any app
 * by the global shortcut or the tray (`src-tauri/src/quick.rs`). The same
 * bundle as the main window, routed here by its label (`main.tsx`). Locked, it
 * is the lock screen at its size; unlocked, one field over the items. Each
 * time it is put up it starts over, and until this showing's read says which
 * of the two it is, it is the field with no items: no rows held is not a
 * locked vault, and nobody is asked to unlock one that is open.
 */
export default function Quick() {
  const { t } = useTranslation()
  const entries = useQuick(state => state.entries)
  const fresh = useQuick(state => state.fresh)
  const shown = useQuick(state => state.shown)
  useQuickWindow()

  return (
    <main
      aria-label={t('Quick search')}
      data-testid="quick-window"
      className="flex h-full flex-col overflow-hidden bg-detail text-text"
    >
      {fresh && !entries ? (
        <Unlock key={shown} />
      ) : (
        <Search key={shown} entries={(fresh && entries) || NONE} loading={!fresh} />
      )}
    </main>
  )
}
