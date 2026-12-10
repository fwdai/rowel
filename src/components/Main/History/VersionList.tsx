import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import type { EntryVersion } from '@/api/history'
import Note from '@/components/elements/Note'
import { CARD } from '@/components/elements/tokens'
import VersionRow from './VersionRow'
import type { Listed } from './useVersions'

interface Props {
  listed: Listed
  onOpen: (version: EntryVersion) => void
}

// The past versions as a card of rows, newest first, the first focused as the
// list arrives so the page is used from the keyboard; and a line saying what
// they are and where they stay.
export default function VersionList({ listed, onOpen }: Props) {
  const { t } = useTranslation()
  const card = useRef<HTMLDivElement>(null)
  const { versions, failed } = listed

  useEffect(() => {
    card.current?.querySelector('button')?.focus()
  }, [versions])

  if (failed)
    return (
      <Note tone="bad" testid="entry-history-error">
        {t('Could not open the history. Please try again.')}
      </Note>
    )
  if (!versions) return null
  if (versions.length === 0)
    return <Note testid="entry-history-empty">{t('No past versions on this device.')}</Note>

  return (
    <>
      <div ref={card} className={CARD} data-testid="entry-history-list">
        {versions.map((version, index) => (
          <VersionRow
            key={version.id}
            version={version}
            index={index}
            onOpen={() => onOpen(version)}
          />
        ))}
      </div>
      <Note className="mt-3">
        {t('Kept on this device only: what the item held before an edit or a sync replaced it.')}
      </Note>
    </>
  )
}
