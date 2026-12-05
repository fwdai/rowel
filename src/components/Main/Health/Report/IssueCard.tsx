import { useId, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { explained, type Issue } from '@/health/issues'
import { cx } from '@/utils/cx'
import Chip from '@/components/elements/Chip'
import {
  ROW_HAIRLINE,
  TEXT_LINK,
  TONE_DOT,
  TONE_INK,
  TOUCH_SLOP
} from '@/components/elements/tokens'
import { ArrowRightGlyph, ChevronRightGlyph } from '../../icons'
import { useReview } from '../review'

// A verb under the explanation: the accent text link, at the explanation's size.
export const ACTION = `${TEXT_LINK} inline-flex items-center gap-1 text-sm font-medium`

// The same verb on a card of the report: with a finger's reach around it, and
// positioned, so that on the phone — where the card itself is a target, see
// Review below — it stands over that target rather than under it.
export const CARD_ACTION = `${ACTION} relative ${TOUCH_SLOP}`

// Review on the phone: not a link under the explanation but the whole card, a
// navigation row as the platform draws one — the box laid over the card
// (`absolute inset-0`, against the card's `relative`), the word kept for a
// screen reader alone, the chevron by the count saying where it leads. The
// card's other verbs come after it and are positioned (`CARD_ACTION`), so
// they stay on top and answer for themselves. Its reach is the card's own, so
// the verb's slop is dropped.
const WHOLE_CARD =
  'max-md:absolute max-md:inset-0 max-md:transition-colors max-md:before:hidden max-md:focus-visible:-outline-offset-2 max-md:active:bg-hover'

interface Props {
  issue: Issue
  /**
   * How many entries have it, or null while there is no answer to give: the
   * audit is still out, or the check behind the issue is off or incomplete.
   */
  count: number | null
  /** A line about the check itself, under the explanation. */
  note?: ReactNode
  /** More verbs after Review. */
  actions?: ReactNode
  /** Unfolded under the verbs. */
  children?: ReactNode
}

// One issue in the report: its name and how many have it, what it means — and
// what to do about it, where any was found — and the way to the entries that
// have it. Nothing found keeps the row, in the
// good ink, so the report reads the same however much it found — and on the
// phone it is then a plain row, not one that leads anywhere.
export default function IssueCard({ issue, count, note, actions, children }: Props) {
  const { t } = useTranslation()
  const review = useReview()
  const nameId = useId()
  const found = count !== null && count > 0

  return (
    <div
      data-testid={`health-issue-${issue.kind}`}
      className={cx('relative grid grid-cols-[auto_minmax(0,1fr)_auto] gap-x-3 px-5 py-4', ROW_HAIRLINE)}
    >
      <span
        aria-hidden
        className={cx(
          'h-2 w-2 self-center rounded-full',
          count === null ? 'bg-line2' : found ? TONE_DOT[issue.tone] : 'bg-good'
        )}
      />
      <h3 id={nameId} className="self-center text-md font-semibold tracking-display text-text">
        {t(issue.title)}
      </h3>
      <div data-testid={`health-issue-${issue.kind}-count`} className="self-center justify-self-end">
        {count === null ? (
          <span className="text-xl font-semibold tracking-display text-text2">—</span>
        ) : found ? (
          <span
            className={cx(
              'text-xl font-semibold tabular-nums tracking-display',
              TONE_INK[issue.tone]
            )}
          >
            {count}
          </span>
        ) : (
          <Chip tone="good" dot>
            {t('None found')}
          </Chip>
        )}
        {found && (
          <ChevronRightGlyph className="-mr-1 ml-1.5 inline-block align-[-2px] text-text3 md:hidden" />
        )}
      </div>
      <div className="col-start-2 col-end-4 mt-1">
        <p className="text-sm text-text2">{found ? explained(t, issue) : t(issue.meaning)}</p>
        {note}
        {(found || actions) && (
          // On the phone Review leaves the row for the card, so a row with no
          // other verb in it takes no room there.
          <div
            className={cx(
              'mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5',
              !actions && 'max-md:mt-0'
            )}
          >
            {found && (
              <button
                type="button"
                data-testid={`health-review-${issue.kind}`}
                aria-describedby={nameId}
                onClick={() => review(issue.kind)}
                className={cx(CARD_ACTION, WHOLE_CARD)}
              >
                <span className="max-md:sr-only">{t('Review')}</span>
                <ArrowRightGlyph size={12} className="max-md:hidden" />
              </button>
            )}
            {actions}
          </div>
        )}
        {children}
      </div>
    </div>
  )
}
