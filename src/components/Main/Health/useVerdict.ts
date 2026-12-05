import { useTranslation } from 'react-i18next'
import { useVault } from '@/store'
import { VERDICTS, attentionCount, healthScore, verdictOf } from '@/health/score'
import { useSummaryLine } from './useSummaryLine'

/**
 * The lockbox summed up, in the words every surface that sums it up uses —
 * the report's score card, Settings › Health, and the row that leads the
 * phone's Settings into the report:
 *
 * - `title`: the verdict in a word. Where there is none: that an audit is
 *   out, that there is nothing to score, or that the audit failed.
 * - `line`: what stands under it (`useSummaryLine`).
 *
 * While an audit is out, the results on screen may be missing a row just
 * written. What was found stands meanwhile, since it is a floor; a lockbox
 * with nothing found says nothing of every password until the answer lands,
 * so its verdict and line wait. The score stays up either way.
 */
export const useVerdict = () => {
  const { t } = useTranslation()
  const audit = useVault(state => state.audit)
  const auditing = useVault(state => state.auditing)
  const waiting = auditing && !!audit && attentionCount(audit) === 0
  const verdict = audit && !waiting ? verdictOf(audit) : null
  const line = useSummaryLine(waiting ? null : audit)

  const title = verdict
    ? t(VERDICTS[verdict])
    : auditing
      ? t('Checking passwords…')
      : audit
        ? t('Nothing to audit yet')
        : t('Couldn’t check your passwords')

  return { audit, verdict, score: audit && healthScore(audit), title, line }
}
