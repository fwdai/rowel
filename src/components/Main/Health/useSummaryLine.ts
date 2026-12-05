import { useTranslation } from 'react-i18next'
import type { Audit } from '@/api/tools'
import { fullyChecked, healthyCount } from '@/health/score'

/**
 * The line under the verdict, the report's and Settings' alike. Leaks are
 * said to be absent only when every password was looked up (`fullyChecked`,
 * as for "All clear"); with nothing found but some passwords not looked up,
 * they are strong and unique and no more is claimed. Otherwise how many are
 * healthy — nothing found wrong with them, as the distribution's Healthy band
 * counts. Null with no audit, or nothing in it.
 */
export const useSummaryLine = (audit: Audit | null): string | null => {
  const { t } = useTranslation()
  const count = audit ? Object.keys(audit).length : 0
  if (!audit || count === 0) return null

  const healthy = healthyCount(audit)
  if (healthy < count) return t('{{healthy}} of {{count}} passwords are healthy', { healthy, count })
  return fullyChecked(audit)
    ? t('Every password is strong, unique and not found in known leaks.')
    : t('Every password is strong and unique.')
}
