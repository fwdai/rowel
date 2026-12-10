import { useTranslation } from 'react-i18next'
import type { EntryVersion } from '@/api/history'
import { useDates } from '@/hooks/useDates'
import { META, ROW_HAIRLINE } from '@/components/elements/tokens'
import { ChevronRightGlyph, HistoryGlyph } from '@/components/Main/icons'

interface Props {
  version: EntryVersion
  index: number
  onOpen: () => void
}

/**
 * One past version as a row of the history's card: the date and time it was
 * replaced, how long ago that was, and the chevron of a row that leads
 * somewhere. The whole row is the target, past the 44pt a finger needs.
 */
export default function VersionRow({ version, index, onOpen }: Props) {
  const { t } = useTranslation()
  const { dateTime, relativeLong } = useDates()
  const replaced = t('Replaced {{when}}', { when: dateTime(version.replacedAt) })

  return (
    <div className={ROW_HAIRLINE}>
      <button
        type="button"
        data-testid={`entry-history-version-${index}`}
        aria-label={replaced}
        onClick={onOpen}
        className="flex min-h-13 w-full cursor-pointer items-center gap-3.5 px-4 py-2 text-left transition-colors hover:bg-hover focus-visible:bg-hover active:bg-hover"
      >
        <span className="grid h-8 w-8 flex-none place-items-center rounded-sm bg-tile text-text2">
          <HistoryGlyph size={16} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-base font-medium text-text">{replaced}</span>
          <span className={`${META} block`}>{relativeLong(version.replacedAt)}</span>
        </span>
        <ChevronRightGlyph className="flex-none text-text3" />
      </button>
    </div>
  )
}
