import { useTranslation } from 'react-i18next'
import SettingsGroup from '@/components/elements/SettingsGroup'
import MasterPasswordRow from './MasterPasswordRow'
import BiometricRow from './BiometricRow'
import SessionGroup from './SessionGroup'
import GeneratorGroup from './GeneratorGroup'
import ScreenCaptureGroup from './ScreenCaptureGroup'

export default function Security() {
  const { t } = useTranslation()

  return (
    <>
      <SettingsGroup label={t('Unlock')}>
        <MasterPasswordRow />
        <BiometricRow />
      </SettingsGroup>
      <SessionGroup />
      <ScreenCaptureGroup />
      <GeneratorGroup />
    </>
  )
}
