import { useTranslation } from 'react-i18next'
import Search from './Search'
import Unlock from './Unlock'
import { useQuick } from './store'
import { useQuickWindow } from './useQuickWindow'

/**
 * The quick window: a small search over the open lockbox, put up over any app
 * by the global shortcut or the tray (`src-tauri/src/quick.rs`). The same
 * bundle as the main window, routed here by its label (`main.tsx`). Locked, it
 * is the lock screen at its size; unlocked, one field over the items. Each
 * time it is put up it starts over.
 */
export default function Quick() {
  const { t } = useTranslation()
  const entries = useQuick(state => state.entries)
  const shown = useQuick(state => state.shown)
  useQuickWindow()

  return (
    <main
      aria-label={t('Quick search')}
      data-testid="quick-window"
      className="flex h-full flex-col overflow-hidden bg-detail text-text"
    >
      {entries ? <Search key={shown} entries={entries} /> : <Unlock key={shown} />}
    </main>
  )
}
