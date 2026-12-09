import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { EntryVersion } from '@/api/history'
import type { EntryMeta } from '@/api/types'
import { closeHistory, restoreVersion } from '@/store'
import { isKnownKind, kindOf } from '@/kinds'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import Panel from '@/components/elements/Panel'
import { FieldsProvider } from '@/components/elements/fields'
import { HistoryGlyph } from '@/components/Main/icons'
import { useVersion } from './useVersion'

interface Props {
  /** The item as the list has it. */
  entry: EntryMeta
  version: EntryVersion
}

/**
 * One past version, read-only, in the kind's own read face: secrets masked,
 * revealable and copyable as on the item itself. Marked as an old version
 * above the rows, with the one thing to do with it below them. Its password
 * history is left out: that block's one action, clearing it, is the current
 * item's.
 *
 * Restoring saves it as the item and closes the history; the item, which
 * reveals itself again as its row moves, shows what was restored.
 */
export default function VersionView({ entry, version }: Props) {
  const { t } = useTranslation()
  const opened = useVersion(entry.id, version.id)
  const [restoring, setRestoring] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The dialog opens only on a kind this build draws; asked again for the type.
  const kind = isKnownKind(entry.type) ? kindOf(entry.type) : null

  const restore = () => {
    if (restoring) return
    setRestoring(true)
    setError(null)
    restoreVersion(entry.id, version.id)
      .then(closeHistory)
      .catch(() => {
        setRestoring(false)
        setError(t('Could not restore this version. Please try again.'))
      })
  }

  return (
    <div className="@container" data-testid="entry-history-version">
      <Panel className="flex items-start gap-3 px-3.5 py-3 max-md:px-4">
        <HistoryGlyph size={16} className="mt-0.5 flex-none text-text2" />
        <p className="text-base text-text2" data-testid="entry-history-old">
          {t(
            'This is an old version of the item. Restoring it makes it the current one; what the item holds now is kept in its history.'
          )}
        </p>
      </Panel>

      {opened.failed && (
        <Note tone="bad" className="mt-5" testid="entry-history-error">
          {t('Could not open the history. Please try again.')}
        </Note>
      )}
      {kind && opened.entry && (
        <div className="mt-5">
          {/* No writer: every field renders its read face. */}
          <FieldsProvider
            value={{
              entry: { ...opened.entry, passwordHistory: undefined },
              set: null,
              attempted: false
            }}
          >
            <kind.Fields />
          </FieldsProvider>
        </div>
      )}

      <div className="mt-6 flex flex-wrap items-center gap-3">
        <Button
          loading={restoring}
          disabled={!opened.entry}
          onClick={restore}
          testid="entry-history-restore"
        >
          {t('Restore this version')}
        </Button>
        {error && <Note tone="bad">{error}</Note>}
      </div>
    </div>
  )
}
