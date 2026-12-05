import { useTranslation } from 'react-i18next'
import { ISSUES, type IssueKind } from '@/health/issues'
import { distribution, issueCounts } from '@/health/score'
import { cx } from '@/utils/cx'
import ScoreRing from '@/components/elements/ScoreRing'
import { CARD, HERO_WASH, TEXT_LINK, TOUCH_SLOP } from '@/components/elements/tokens'
import { ArrowRightGlyph } from '../../icons'
import { useReview } from '../review'
import { useVerdict } from '../useVerdict'
import Distribution from './Distribution'

// The report's lead: the score, what it means in a word and a line, the one
// thing to do first, and how the passwords split. While the audit is out, the
// same card with no answers in it, so nothing moves when they land (the ring
// sets the card's height, not the lines beside it). On the phone the card is
// the screen's width less its gutters, so the ring and the padding come down a
// step to leave the words a column worth reading.
export default function ScoreCard() {
  const { t } = useTranslation()
  const review = useReview()
  const { audit, verdict, score, title, line } = useVerdict()

  // Whole sentences per kind, so a language that inflects the noun gets to.
  const START: Record<IssueKind, (count: number) => string> = {
    breached: count => t('Start with the {{count}} breached passwords', { count }),
    reused: count => t('Start with the {{count}} reused passwords', { count }),
    weak: count => t('Start with the {{count}} weak passwords', { count }),
    unsecured: count => t('Start with the {{count}} unsecured logins', { count })
  }

  const counts = audit && issueCounts(audit)
  // The most urgent issue there is something to do about.
  const next =
    counts &&
    ISSUES.map(({ kind }) => ({ kind, count: counts[kind] ?? 0 })).find(({ count }) => count > 0)

  return (
    <div data-testid="health-score-card" className={cx(CARD, HERO_WASH, 'mt-3')}>
      <div className="flex items-center gap-6 p-6 pb-5 max-md:gap-4 max-md:p-5 max-md:pb-4">
        <div className="flex-none text-text max-md:[&>svg]:size-[84px]">
          <ScoreRing score={score} size={104} testid="health-score" />
        </div>
        <div className="min-w-0 flex-1">
          <div
            data-testid="health-verdict"
            className={cx(
              'text-xl font-semibold tracking-display',
              verdict ? 'text-text' : 'text-text2'
            )}
          >
            {title}
          </div>
          {line && (
            <p data-testid="health-summary" className="mt-1 text-base text-text2">
              {line}
            </p>
          )}
          {next && (
            // Text and arrow flow as one run of text rather than two flex
            // items, so a sentence that wraps takes its arrow along to the end
            // of its last line instead of leaving it at the column's far edge.
            // A no-break space holds the arrow to the last word — text, so the
            // ordinary rules keep the two together — and the span keeps the
            // space and the glyph from parting, which a browser may otherwise
            // do beside an inline image.
            <button
              type="button"
              data-testid="health-next-step"
              onClick={() => review(next.kind)}
              className={cx(TEXT_LINK, TOUCH_SLOP, 'relative mt-3 text-left text-base font-medium')}
            >
              {START[next.kind](next.count)}
              <span className="whitespace-nowrap">
                {' '}
                <ArrowRightGlyph size={13} className="ml-0.5 inline-block align-[-1px]" />
              </span>
            </button>
          )}
        </div>
      </div>
      <div className="px-6 pb-5 max-md:px-5 max-md:pb-4">
        <Distribution bands={audit && distribution(audit)} />
      </div>
    </div>
  )
}
