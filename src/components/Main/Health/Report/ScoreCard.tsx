import { useTranslation } from 'react-i18next'
import type { Audit } from '@/api/tools'
import { setHealthFilter } from '@/store'
import { ISSUES, type IssueKind } from '@/health/issues'
import {
  VERDICTS,
  distribution,
  healthScore,
  healthyCount,
  issueCounts,
  verdictOf
} from '@/health/score'
import { cx } from '@/utils/cx'
import ScoreRing from '@/components/elements/ScoreRing'
import { CARD, HERO_WASH, TEXT_LINK } from '@/components/elements/tokens'
import { ArrowRightGlyph } from '../../icons'
import { useBreachCheck } from '../useBreachCheck'
import Distribution from './Distribution'

// The report's lead: the score, what it means in a word and a line, the one
// thing to do first, and how the passwords split. `null` while the audit is
// out — the same card with no answers in it, so nothing moves when they land
// (the ring sets the card's height, not the lines beside it).
export default function ScoreCard({ audit }: { audit: Audit | null }) {
  const { t } = useTranslation()
  const { check } = useBreachCheck()
  const monitoring = check !== 'off'

  // Whole sentences per kind, so a language that inflects the noun gets to.
  const START: Record<IssueKind, (count: number) => string> = {
    breached: count => t('Start with the {{count}} breached passwords', { count }),
    reused: count => t('Start with the {{count}} reused passwords', { count }),
    weak: count => t('Start with the {{count}} weak passwords', { count })
  }

  const verdict = audit && verdictOf(audit)
  const total = audit ? Object.keys(audit).length : 0
  const counts = audit && issueCounts(audit)
  // The most urgent issue there is something to do about. Breaches are left
  // out while monitoring is off, as the list leaves them out.
  const next =
    counts &&
    ISSUES.find(({ kind }) => counts[kind] > 0 && (kind !== 'breached' || monitoring))

  // Leaks are claimed absent only when every password was looked up.
  const line = !audit
    ? null
    : verdict === 'clear'
      ? check === 'done'
        ? t('Every password is strong, unique and not found in known leaks.')
        : t('Every password is strong and unique.')
      : t('{{healthy}} of {{count}} passwords are healthy', {
          healthy: healthyCount(audit),
          count: total
        })

  return (
    <div data-testid="health-score-card" className={cx(CARD, HERO_WASH, 'mt-3')}>
      <div className="flex items-center gap-6 p-6 pb-5">
        <div className="flex-none text-text">
          <ScoreRing score={audit && healthScore(audit)} size={104} testid="health-score" />
        </div>
        <div className="min-w-0 flex-1">
          <div
            data-testid="health-verdict"
            className={cx(
              'text-xl font-semibold tracking-display',
              verdict ? 'text-text' : 'text-text2'
            )}
          >
            {verdict ? t(VERDICTS[verdict]) : t('Checking passwords…')}
          </div>
          {line && (
            <p data-testid="health-summary" className="mt-1 text-base text-text2">
              {line}
            </p>
          )}
          {next && counts && (
            <button
              type="button"
              data-testid="health-next-step"
              onClick={() => setHealthFilter(next.kind)}
              className={cx(TEXT_LINK, 'mt-3 inline-flex items-center gap-1.5 text-left text-base font-medium')}
            >
              {START[next.kind](counts[next.kind])}
              <ArrowRightGlyph size={13} className="flex-none" />
            </button>
          )}
        </div>
      </div>
      <div className="px-6 pb-5">
        <Distribution bands={audit && distribution(audit)} unchecked={!monitoring} />
      </div>
    </div>
  )
}
