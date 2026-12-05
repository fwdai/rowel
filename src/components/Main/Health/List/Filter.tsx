import { useTranslation } from 'react-i18next'
import { useUi, useVault, setHealthFilter } from '@/store'
import { ISSUES } from '@/health/issues'
import { attentionCount, issueCounts } from '@/health/score'
import type { HealthFilter } from '@/health/rows'
import MenuSelect from '@/components/elements/MenuSelect'

// Beside the Health title, where the other views keep Sort: what the list is
// narrowed to and how many that is, opening a menu of everything that needs
// doing or one kind of it, each with its count. All counts an entry once
// however many issues it has; the kinds count it under each of its own. A
// kind the audit has no figure for (`issueCounts`) — breaches while
// monitoring is off or a lookup failed — is a dash, never a zero.
export default function Filter() {
  const { t } = useTranslation()
  const filter = useUi(state => state.healthFilter)
  const audit = useVault(state => state.audit)

  // A lockbox with no passwords has nothing to narrow.
  if (audit && Object.keys(audit).length === 0) return null

  const counts = audit && issueCounts(audit)
  const options: { value: HealthFilter; label: string; meta?: string | number }[] = [
    { value: 'all', label: t('All issues'), meta: audit ? attentionCount(audit) : undefined },
    ...ISSUES.map(({ kind, title }) => ({
      value: kind,
      label: t(title),
      meta: counts ? (counts[kind] ?? '—') : undefined
    }))
  ]

  return (
    <MenuSelect
      compact
      label={t('Filter by issue')}
      options={options}
      value={filter}
      onChange={setHealthFilter}
      testidPrefix="health-filter"
    />
  )
}
