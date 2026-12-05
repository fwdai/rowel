import { cx } from '@/utils/cx'
import { useTranslation } from 'react-i18next'
import { toneOf, type IssueKind } from '@/health/issues'
import { META_TYPE, TONE_INK } from '@/components/elements/tokens'

// An audit issue as a row badge: a bordered pill in `currentColor`, so one
// ink token sets both the label and the outline.
export default function Flag({ kind }: { kind: IssueKind }) {
  const { t } = useTranslation()
  return (
    <span
      className={cx(
        `flex-none rounded-sm border border-current px-1.5 ${META_TYPE} opacity-85`,
        TONE_INK[toneOf(kind)]
      )}
    >
      {t(kind)}
    </span>
  )
}
