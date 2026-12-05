import { useTranslation } from 'react-i18next'
import { useVault, runAudit } from '@/store'
import { cx } from '@/utils/cx'
import IconButton from '@/components/elements/IconButton'
import { RefreshGlyph } from '../../icons'

// Runs the audit again. Any audit that is out spins it — a save or a
// switched-on monitor starts one too — and a press while one is out waits for
// it rather than starting a second. Its size is the caller's: the desktop's
// 28px tile, or the phone's header action.
export default function CheckAgain({ className }: { className?: string }) {
  const { t } = useTranslation()
  const busy = useVault(state => state.auditing)

  return (
    <IconButton
      title={t('Check again')}
      testid="health-check-again"
      className={className}
      onClick={() => {
        if (!busy) void runAudit()
      }}
    >
      <RefreshGlyph className={cx(busy && 'animate-spin')} />
    </IconButton>
  )
}
