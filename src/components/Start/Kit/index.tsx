import { useTranslation } from 'react-i18next'
import { useActivityPing } from '@/hooks/useActivityPing'
import Offer from '@/components/elements/RecoveryKit/Offer'
import StepHeader from '../shared/StepHeader'
import { COLUMN } from '../shared/layout'

interface Props {
  /** On to the rest of the first run, with a kit made or skipped. */
  onDone: () => void
}

/**
 * The first run's offer of a recovery kit, right after the master password is
 * set: the password was typed a moment ago, so the kit is made without asking
 * for it again. Skipping costs nothing now; Health says so later.
 *
 * The vault is open behind this step, so it feeds the idle clock as the
 * vault's own screens do: a lock here would take the code being written down
 * with it.
 */
export default function Kit({ onDone }: Props) {
  const { t } = useTranslation()
  useActivityPing()
  return (
    <>
      <StepHeader
        eyebrow={t('Get started · Recovery')}
        title={t('In case you forget it')}
        body={t('A recovery kit is a code that opens your vault without your master password.')}
      />
      <div className={`${COLUMN} mt-8`}>
        <Offer
          block
          intro={t(
            'Write it down and keep it somewhere safe, away from your devices. You can make one later in Settings.'
          )}
          onDone={onDone}
          onSkip={onDone}
        />
      </div>
    </>
  )
}
