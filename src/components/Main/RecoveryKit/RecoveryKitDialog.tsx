import { useTranslation } from 'react-i18next'
import { recoveryKitCancel } from '@/api/recovery'
import { closeRecoveryKit, refreshApp, type RecoveryKitDialog as Dialog } from '@/store'
import Frame from '@/components/elements/Frame'
import Note from '@/components/elements/Note'
import RecoveryKit from '@/components/elements/RecoveryKit'
import Offer from '@/components/elements/RecoveryKit/Offer'

const TITLE_ID = 'recovery-kit-title'

/**
 * A code to show and confirm, or the offer of one. Closing it before the
 * group is typed back writes nothing: the code Rust holds goes with it.
 */
export default function RecoveryKitDialog({ dialog }: { dialog: Dialog }) {
  const { t } = useTranslation()

  const close = () => {
    void recoveryKitCancel().catch(() => {})
    closeRecoveryKit()
  }

  const done = () => {
    closeRecoveryKit()
    void refreshApp()
  }

  const intro =
    dialog.step === 'offer' && dialog.reason === 'recovered'
      ? t(
          'You’re back in, on your new master password. The code you used has stopped working. Make a new kit so this can’t lock you out again.'
        )
      : t('Your old recovery kit stopped working with the password change. Make a new one now.')

  return (
    <Frame
      onClose={close}
      labelledBy={TITLE_ID}
      testid="recovery-kit-modal"
      fit="screen"
      className="w-dialog"
    >
      <div className="max-h-[80vh] overflow-y-auto p-7">
        <h2 id={TITLE_ID} className="text-lg font-semibold tracking-display">
          {dialog.step === 'offer' ? t('Make a new recovery kit') : t('Your recovery kit')}
        </h2>
        {dialog.unchanged.length > 0 && (
          <Note tone="bad" testid="recovery-kit-unchanged" className="mt-1.5">
            {t(
              'Some lockboxes on this device kept their own password, and their old recovery kit still opens them.'
            )}
          </Note>
        )}
        <div className="mt-5">
          {dialog.step === 'offer' ? (
            <Offer intro={intro} onDone={done} onSkip={closeRecoveryKit} />
          ) : (
            <RecoveryKit draft={dialog.draft} onDone={done} />
          )}
        </div>
      </div>
    </Frame>
  )
}
