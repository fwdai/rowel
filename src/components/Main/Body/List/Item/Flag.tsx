import { cx } from '@/utils/cx'
import { useTranslation } from 'react-i18next'
import { toneOf, type IssueKind, type Tone } from '@/health/issues'
import { META_TYPE } from '@/components/elements/tokens'

const INK: Record<Tone, string> = { bad: 'text-bad', warn: 'text-warn' }

// An audit issue as a row badge: a bordered pill in `currentColor`, so one
// ink token sets both the label and the outline.
export default function Flag({ kind }: { kind: IssueKind }) {
  const { t } = useTranslation()
  return (
    <span
      className={cx(
        `flex-none rounded-sm border border-current px-1.5 ${META_TYPE} opacity-85`,
        INK[toneOf(kind)]
      )}
    >
      {t(kind)}
    </span>
  )
}
