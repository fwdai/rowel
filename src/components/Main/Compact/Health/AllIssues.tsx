import { useTranslation } from 'react-i18next'
import { useVault } from '@/store'
import { alertOf, attentionCount } from '@/health/score'
import { cx } from '@/utils/cx'
import { ROW_HAIRLINE, TONE_DOT, TONE_INK } from '@/components/elements/tokens'
import { useReview } from '../../Health/review'
import { ChevronRightGlyph } from '../../icons'

// The first row of the report's issues card on the phone: every item with an
// issue, the list the desktop shows beside the report before anything is
// narrowed. Drawn on an issue card's line — the dot, the name, the count in
// the lockbox's most urgent tone — as one navigation row. Not there while
// nothing needs doing, or before the audit has said.
export default function AllIssues() {
  const { t } = useTranslation()
  const review = useReview()
  const audit = useVault(state => state.audit)
  const tone = audit && alertOf(audit)

  if (!audit || !tone) return null

  return (
    <button
      type="button"
      data-testid="health-review-all"
      onClick={() => review('all')}
      className={cx(
        'grid w-full cursor-pointer grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-3 px-5 py-3.5 text-left transition-colors focus-visible:-outline-offset-2 active:bg-hover',
        ROW_HAIRLINE
      )}
    >
      <span aria-hidden className={cx('h-2 w-2 rounded-full', TONE_DOT[tone])} />
      {/* The space is not laid out between grid items, but it keeps the name
          and the count two words in the button's accessible name. */}
      <span className="text-md font-semibold tracking-display text-text">{t('All issues')}</span>{' '}
      <span className="flex items-center gap-1.5">
        <span className={cx('text-xl font-semibold tabular-nums tracking-display', TONE_INK[tone])}>
          {attentionCount(audit)}
        </span>
        <ChevronRightGlyph className="-mr-1 text-text3" />
      </span>
    </button>
  )
}
