import { useId, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { setHealthFilter } from '@/store'
import type { Issue, Tone } from '@/health/issues'
import { cx } from '@/utils/cx'
import Chip from '@/components/elements/Chip'
import { ROW_HAIRLINE, TEXT_LINK } from '@/components/elements/tokens'
import { ArrowRightGlyph } from '../../icons'

const DOT: Record<Tone, string> = { bad: 'bg-bad', warn: 'bg-warn' }
const INK: Record<Tone, string> = { bad: 'text-bad', warn: 'text-warn' }

// A verb under the explanation: the accent text link, at the explanation's size.
export const ACTION = `${TEXT_LINK} inline-flex items-center gap-1 text-sm font-medium`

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

// One issue in the report: its name and how many have it, what it means, and
// the way to the entries that have it. Nothing found keeps the row, in the
// good ink, so the report reads the same however much it found.
export default function IssueCard({ issue, count, note, actions, children }: Props) {
  const { t } = useTranslation()
  const nameId = useId()
  const found = count !== null && count > 0

  return (
    <div
      data-testid={`health-issue-${issue.kind}`}
      className={cx('grid grid-cols-[auto_minmax(0,1fr)_auto] gap-x-3 px-5 py-4', ROW_HAIRLINE)}
    >
      <span
        aria-hidden
        className={cx(
          'h-2 w-2 self-center rounded-full',
          count === null ? 'bg-line2' : found ? DOT[issue.tone] : 'bg-good'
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
            className={cx('text-xl font-semibold tabular-nums tracking-display', INK[issue.tone])}
          >
            {count}
          </span>
        ) : (
          <Chip tone="good" dot>
            {t('None found')}
          </Chip>
        )}
      </div>
      <div className="col-start-2 col-end-4 mt-1">
        <p className="text-sm text-text2">{t(issue.explanation)}</p>
        {note}
        {(found || actions) && (
          <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5">
            {found && (
              <button
                type="button"
                data-testid={`health-review-${issue.kind}`}
                aria-describedby={nameId}
                onClick={() => setHealthFilter(issue.kind)}
                className={ACTION}
              >
                {t('Review')}
                <ArrowRightGlyph size={12} />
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
