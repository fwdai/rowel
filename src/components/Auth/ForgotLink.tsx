import { useTranslation } from 'react-i18next'
import TextLink from '@/components/Start/shared/TextLink'

/** The quiet way to the recovery screen, under the passphrase card. */
export default function ForgotLink({ onClick }: { onClick: () => void }) {
  const { t } = useTranslation()
  return (
    <div className="mt-4 flex justify-center">
      <TextLink testid="forgot-password-link" onClick={onClick}>
        {t('Forgot password?')}
      </TextLink>
    </div>
  )
}
