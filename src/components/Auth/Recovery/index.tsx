import { useTranslation } from 'react-i18next'
import { recoverWithCode } from '@/api/recovery'
import { enterMain, offerRecoveryKit, useApp } from '@/store'
import Eyebrow from '@/components/elements/Eyebrow'
import RecoveryForm from '@/components/elements/RecoveryForm'
import TextLink from '@/components/Start/shared/TextLink'

interface Props {
  /** Back to the master password. */
  onBack: () => void
}

/**
 * "Forgot password?": the vault opened with its recovery code and put on a
 * new master password in the same step, which ends the kit used — a new one is
 * offered as soon as the vault is open. A device that holds no kit for the
 * vault (none was made, or it was removed) says so rather than asking for a
 * code nothing here could check.
 */
export default function Recovery({ onBack }: Props) {
  const { t } = useTranslation()
  const kit = useApp(state => state.status?.recoveryKit.state === 'kit')

  const recover = (code: string, password: string) =>
    recoverWithCode(code, password).then(async ({ unlock, unchanged }) => {
      if (await enterMain(unlock)) offerRecoveryKit('recovered', unchanged)
    })

  return (
    <div data-testid="recovery-screen" className="mx-auto w-full max-w-[384px]">
      <Eyebrow>{t('Forgot password')}</Eyebrow>
      <h1 className="mt-2.5 text-center text-2xl font-medium tracking-display text-text">
        {kit ? t('Use your recovery kit') : t('No recovery kit here')}
      </h1>
      <p className="mx-auto mt-2 text-center text-base leading-relaxed text-text2">
        {kit
          ? t('Enter the code from your kit and choose a new master password. The code stops working once it is used.')
          : t('This device has no recovery kit for this vault, so it can only be opened with the master password.')}
      </p>
      {kit && (
        <div className="mt-7">
          <RecoveryForm
            onRecover={recover}
            submitLabel={t('Recover vault')}
            testid="recovery-form"
          />
        </div>
      )}
      <div className="mt-5 flex justify-center">
        <TextLink testid="recovery-back" onClick={onBack}>
          {t('Back to unlock')}
        </TextLink>
      </div>
    </div>
  )
}
