import { useTranslation } from 'react-i18next'
import { connectAccount } from '@/store'
import WebDavForm from '@/components/elements/WebDavForm'
import StepHeader from '../shared/StepHeader'
import { COLUMN } from '../shared/layout'

interface Props {
  /** The step's place in the flow, as the screen it stands in names it. */
  eyebrow: string
  /** Back to the screen's own choices, where it has any beside the form. */
  onCancel?: () => void
}

// WebDAV's sign-in, where a cloud's consent would be waited on: the first
// run's account step and its backup step both show it. The probe that
// follows is any connect's, so the screen goes on from what it finds.
export default function WebDav({ eyebrow, onCancel }: Props) {
  const { t } = useTranslation()
  return (
    <>
      <StepHeader eyebrow={eyebrow} title={t('Sign in to your WebDAV server')} />
      <div className={`${COLUMN} mt-8`}>
        <WebDavForm
          block
          testid="start-webdav-form"
          onConnect={login => connectAccount('webDav', login)}
          onCancel={onCancel}
        />
      </div>
    </>
  )
}
