import { useTranslation } from 'react-i18next'
import { useVault } from '@/store'
import { useDates } from '@/hooks/useDates'
import { useNow } from '@/hooks/useNow'
import { cx } from '@/utils/cx'
import { META } from '@/components/elements/tokens'

// Often enough that "1 minute ago" turns over when it should.
const TICK_MS = 30_000

// How fresh the report is: when the audit last landed, or that one is out.
// Placed by the caller — beside the heading on the desktop, under the title on
// the phone, whose title row has the way to check again in its corner.
export default function Checked({ className }: { className?: string }) {
  const { t } = useTranslation()
  const { relativeLong } = useDates()
  const now = useNow(TICK_MS)
  const at = useVault(state => state.auditedAt)
  const busy = useVault(state => state.auditing)

  return (
    <span data-testid="health-checked" aria-live="polite" className={cx(META, className)}>
      {busy ? t('Checking…') : at ? t('Checked {{when}}', { when: relativeLong(at, now) }) : null}
    </span>
  )
}
