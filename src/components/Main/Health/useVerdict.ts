import { useTranslation } from 'react-i18next'
import { useVault } from '@/store'
import { VERDICTS, healthScore, verdictOf } from '@/health/score'
import { useSummaryLine } from './useSummaryLine'

/**
 * The lockbox summed up, in the words every surface that sums it up uses —
 * the report's score card, Settings › Health, and the row that leads the
 * phone's Settings into the report:
 *
 * - `title`: the verdict in a word. Where there is none: that there is
 *   nothing to score, that the first audit is out, or that it failed.
 * - `line`: what stands under it (`useSummaryLine`).
 */
export const useVerdict = () => {
  const { t } = useTranslation()
  const audit = useVault(state => state.audit)
  const auditing = useVault(state => state.auditing)
  const verdict = audit && verdictOf(audit)
  const line = useSummaryLine(audit)

  const title = verdict
    ? t(VERDICTS[verdict])
    : audit
      ? t('Nothing to audit yet')
      : auditing
        ? t('Checking passwords…')
        : t('Couldn’t check your passwords')

  return { audit, verdict, score: audit && healthScore(audit), title, line }
}
