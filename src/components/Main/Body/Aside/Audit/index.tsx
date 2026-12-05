import { useVault, usePrefs } from '@/store'
import type { Audit, AuditItem } from '@/api/tools'
import { useTranslation } from 'react-i18next'
import Score from './Score'
import Panel from '@/components/elements/Panel'
import { LABEL, ROW_HAIRLINE } from '@/components/elements/tokens'
import { breachedFigure } from '@/health/score'
import { cx } from '@/utils/cx'

const count = (audit: Audit, property: keyof AuditItem) =>
  Object.values(audit).filter(item => item[property]).length

export default function Audit() {
  const { t } = useTranslation()
  const audit = useVault(state => state.audit)
  const breachCheck = usePrefs(state => state.breachCheck)
  const isPristine = useVault(state => state.items.length === 0)

  if (isPristine || !audit) return null

  // `key` is the untranslated slug — the label is localised, so e2e selectors
  // and the React key both hang off the slug instead. `value` is undefined
  // when the audit has no answer to give, drawn as a muted "—".
  const stats: {
    key: string
    label: string
    value: number | undefined
    dot: string
    show: boolean
  }[] = [
    { key: 'weak', label: t('Weak'), value: count(audit, 'isWeak'), dot: 'bg-bad', show: true },
    {
      key: 'reused',
      label: t('Reused'),
      value: count(audit, 'isRepeating'),
      dot: 'bg-warn',
      show: true
    },
    {
      key: 'breached',
      label: t('Breached'),
      value: breachedFigure(audit),
      dot: 'bg-bad',
      show: !!breachCheck
    }
  ]

  return (
    <div className="mx-auto flex max-w-[420px] flex-col items-center py-4">
      <div className={LABEL}>{t('Password Audit')}</div>
      <div className="mt-6">
        <Score audit={audit} />
      </div>
      <Panel className="mt-8 w-full">
        {stats
          .filter(s => s.show)
          .map(s => (
            <div
              key={s.key}
              data-testid={`audit-stat-${s.key}`}
              className={`flex items-center gap-3 px-4 py-3 ${ROW_HAIRLINE}`}
            >
              <span className={`h-1.5 w-1.5 flex-none rounded-full ${s.dot}`} />
              <span className="flex-1 text-base text-text2">{s.label}</span>
              <span
                data-testid="audit-stat-value"
                className={cx(
                  'text-base tabular-nums',
                  s.value === undefined ? 'text-text2' : 'text-text'
                )}
              >
                {s.value ?? '—'}
              </span>
            </div>
          ))}
      </Panel>
    </div>
  )
}
