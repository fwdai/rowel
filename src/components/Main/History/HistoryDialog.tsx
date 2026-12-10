import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { EntryVersion } from '@/api/history'
import { closeHistory, useVault } from '@/store'
import { isKnownKind } from '@/kinds'
import { useBack } from '@/hooks/useBack'
import { useDates } from '@/hooks/useDates'
import Frame from '@/components/elements/Frame'
import DialogHeader from '@/components/elements/DialogHeader'
import IconButton from '@/components/elements/IconButton'
import { useFrameOwnsClose } from '@/components/elements/frameContext'
import { BackGlyph } from '@/components/Main/icons'
import { cx } from '@/utils/cx'
import VersionList from './VersionList'
import VersionView from './VersionView'
import { useVersions } from './useVersions'

const TITLE_ID = 'entry-history-title'

/**
 * An item's past versions on this device: the list, newest first, and one of
 * them opened read-only with its one action, restoring it. Two pages in one
 * frame, turned the way the kind picker turns its question, under a Back
 * control; Android's Back is that control while a version is open.
 *
 * An item that leaves the list under it — archived, or taken by a sync merge —
 * or is of a kind this build cannot draw has no history to show, and the
 * dialog closes.
 */
export default function HistoryDialog({ entryId }: { entryId: string }) {
  const { t } = useTranslation()
  const { dateTime } = useDates()
  const entry = useVault(state => state.items.find(item => item.id === entryId))
  const versions = useVersions(entryId, entry?.updatedAt)
  const [opened, setOpened] = useState<EntryVersion | null>(null)
  const [turn, setTurn] = useState<'forward' | 'back' | null>(null)
  const sheet = useFrameOwnsClose()
  const gone = !entry || !isKnownKind(entry.type)

  const back = () => {
    setTurn('back')
    setOpened(null)
  }
  useBack(back, opened !== null, 'overlay')

  useEffect(() => {
    if (gone) closeHistory()
  }, [gone])
  if (gone) return null

  const open = (version: EntryVersion) => {
    setTurn('forward')
    setOpened(version)
  }

  return (
    <Frame
      onClose={closeHistory}
      labelledBy={TITLE_ID}
      testid="entry-history"
      align="center"
      hideClose
      className="flex max-h-[85vh] w-dialog-lg"
    >
      <div className={cx('@container flex w-full flex-col', !sheet && 'bg-pane')}>
        <DialogHeader
          id={TITLE_ID}
          title={opened ? t('Past version') : t('History')}
          description={
            opened ? t('Replaced {{when}}', { when: dateTime(opened.replacedAt) }) : entry.title
          }
          onClose={closeHistory}
          leading={
            opened && (
              <IconButton
                muted
                label={t('Back')}
                title={t('Back')}
                testid="entry-history-back"
                onClick={back}
                className="self-center"
              >
                <BackGlyph size={16} />
              </IconButton>
            )
          }
          className="px-7 @max-[500px]:px-5"
        />
        {/* Keyed by page, so a turn mounts the new page and plays its step. */}
        <div
          key={opened ? opened.id : 'list'}
          className={cx(
            'min-h-0 overflow-y-auto p-7 @max-[500px]:p-5',
            turn === 'forward' && 'animate-step-forward',
            turn === 'back' && 'animate-step-back'
          )}
        >
          {opened ? (
            <VersionView entry={entry} version={opened} />
          ) : (
            <VersionList listed={versions} onOpen={open} />
          )}
        </div>
      </div>
    </Frame>
  )
}
