import { useTranslation } from 'react-i18next'
import { useVault } from '@/store'
import { VERDICTS, healthScore, pendingCount, verdictOf } from '@/health/score'
import { useSummaryLine } from './useSummaryLine'

/**
 * The lockbox summed up, in the words every surface that sums it up uses —
 * the report's score card, Settings › Health, and the row that leads the
 * phone's Settings into the report:
 *
 * - `title`: the verdict in a word. Where there is none: that the audit is
 *   out, that some passwords could not be checked (entries still pending with
 *   no audit out to answer for them), or that there is nothing to score.
 * - `line`: what stands under it (`useSummaryLine`).
 */
export const useVerdict = () => {
  const { t } = useTranslation()
  const audit = useVault(state => state.audit)
  const auditing = useVault(state => state.auditing)
  const verdict = audit && verdictOf(audit)
  const line = useSummaryLine(audit)
  const pending = audit ? pendingCount(audit) : 0

  const title = verdict
    ? t(VERDICTS[verdict])
    : !audit || (pending > 0 && auditing)
      ? t('Checking passwords…')
      : pending > 0
        ? t('Couldn’t check {{count}} passwords', { count: pending })
        : t('Nothing to audit yet')

  return { audit, verdict, score: audit && healthScore(audit), title, line }
}
