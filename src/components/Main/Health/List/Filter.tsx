import { useTranslation } from 'react-i18next'
import { usePrefs, useUi, useVault, setHealthFilter } from '@/store'
import { ISSUES } from '@/health/issues'
import { healthyCount, issueCounts } from '@/health/score'
import type { HealthFilter } from '@/health/rows'
import Segmented from '@/components/elements/Segmented'

// Under the Health title, where the other views keep their search: everything
// that needs doing, or one kind of it, each with how many. All counts an entry
// once however many issues it has; the kinds count it under each of its own.
// The segments wrap two to a line where a language's names will not fit the
// column on one, rather than truncating any of them. Breaches have no count
// while monitoring is off: there is no answer to give.
export default function Filter() {
  const { t } = useTranslation()
  const filter = useUi(state => state.healthFilter)
  const audit = useVault(state => state.audit)
  const monitoring = usePrefs(state => state.breachCheck)

  // A lockbox with no passwords has nothing to narrow.
  if (audit && Object.keys(audit).length === 0) return null

  const counts = audit && issueCounts(audit)
  const options: { value: HealthFilter; label: string; meta?: string | number }[] = [
    {
      value: 'all',
      label: t('All'),
      meta: audit ? Object.keys(audit).length - healthyCount(audit) : undefined
    },
    ...ISSUES.map(({ kind, title }) => ({
      value: kind,
      label: t(title),
      meta: !counts ? undefined : kind === 'breached' && !monitoring ? '—' : counts[kind]
    }))
  ]

  return (
    <Segmented
      options={options}
      value={filter}
      onChange={setHealthFilter}
      name={t('Filter by issue')}
      testidPrefix="health-filter"
      wrap
      className="mt-3"
    />
  )
}
