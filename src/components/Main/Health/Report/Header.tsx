import { useTranslation } from 'react-i18next'
import { useVault, runAudit } from '@/store'
import { useDates } from '@/hooks/useDates'
import { useNow } from '@/hooks/useNow'
import { cx } from '@/utils/cx'
import IconButton from '@/components/elements/IconButton'
import { LABEL, META } from '@/components/elements/tokens'
import { RefreshGlyph } from '../../icons'

// Often enough that "1 minute ago" turns over when it should.
const TICK_MS = 30_000

// The report's heading, and how fresh it is: when the audit last landed, and
// the way to run it again. Any audit that is out spins the control — a save
// or a switched-on monitor starts one too — and a press while one is out
// waits for it rather than starting a second.
export default function Header() {
  const { t } = useTranslation()
  const { relativeLong } = useDates()
  const now = useNow(TICK_MS)
  const at = useVault(state => state.auditedAt)
  const busy = useVault(state => state.audits > 0)

  return (
    <div className="flex items-center gap-2">
      <h2 className={cx(LABEL, 'min-w-0 flex-1 truncate')}>{t('Lockbox health')}</h2>
      <span data-testid="health-checked" aria-live="polite" className={META}>
        {busy ? t('Checking…') : at ? t('Checked {{when}}', { when: relativeLong(at, now) }) : null}
      </span>
      <IconButton
        title={t('Check again')}
        testid="health-check-again"
        onClick={() => {
          if (!busy) void runAudit()
        }}
      >
        <RefreshGlyph className={cx(busy && 'animate-spin')} />
      </IconButton>
    </div>
  )
}
