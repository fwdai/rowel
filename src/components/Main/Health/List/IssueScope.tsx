import { useTranslation } from 'react-i18next'
import { useUi, useVault, usePlaintext, setHealthFilter } from '@/store'
import { ISSUES } from '@/health/issues'
import type { HealthFilter } from '@/health/rows'
import { attentionCount, issueCounts } from '@/health/score'
import { isMobile } from '@/lib/platform'
import { cx } from '@/utils/cx'
import { TONE_DOT } from '@/components/elements/tokens'
import ScopeMenu, { type ScopeOption, type ScopeProps } from '../../Body/ListColumn/ScopeMenu'
import { LaptopGlyph, ShieldGlyph } from '../../icons'

// Health narrowed by issue, from the list title's menu as All Items is by
// kind: everything that needs doing, or one kind of it, each with how many.
// All counts an entry once however many issues it has; the kinds count it
// under each of its own. A kind the audit has no figure for (`issueCounts`) —
// breaches while monitoring is off or a lookup failed — is a dash, never a
// zero, and so is every count until the first audit lands. On the desktop the
// files on this computer come last, counted by the last check of them.
export default function IssueScope(props: ScopeProps) {
  const { t } = useTranslation()
  const filter = useUi(state => state.healthFilter)
  const audit = useVault(state => state.audit)
  const files = usePlaintext(state => state.scan?.findings.length)
  const counts = audit && issueCounts(audit)

  const issues: ScopeOption<Exclude<HealthFilter, 'all'>>[] = ISSUES.map(({ kind, title, tone }) => ({
    value: kind,
    label: t(title),
    // The issue's tone as a dot, centred in a glyph's box so the names line up.
    glyph: (
      <span aria-hidden className="grid h-4 w-4 place-items-center">
        <span className={cx('h-2 w-2 rounded-full', TONE_DOT[tone])} />
      </span>
    ),
    count: counts?.[kind] ?? '—'
  }))
  const options = isMobile
    ? issues
    : [
        ...issues,
        {
          value: 'files' as const,
          label: t('On this computer'),
          glyph: <LaptopGlyph size={16} stroke={1.7} />,
          count: files ?? '—'
        }
      ]

  return (
    <ScopeMenu
      all={{
        label: t('All issues'),
        glyph: <ShieldGlyph size={16} stroke={1.7} />,
        count: audit ? attentionCount(audit) : '—'
      }}
      options={options}
      value={filter === 'all' ? null : filter}
      onPick={kind => setHealthFilter(kind ?? 'all')}
      {...props}
    />
  )
}
