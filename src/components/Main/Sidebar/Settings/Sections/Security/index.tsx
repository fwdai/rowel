import { useTranslation } from 'react-i18next'
import SettingsGroup from '@/components/elements/SettingsGroup'
import MasterPasswordRow from './MasterPasswordRow'
import BiometricRow from './BiometricRow'
import ReentryRow from './ReentryRow'
import SessionGroup from './SessionGroup'
import GeneratorGroup from './GeneratorGroup'
import RecoveryKit from './RecoveryKit'
import ScreenCaptureGroup from './ScreenCaptureGroup'
import IconsGroup from './IconsGroup'

export default function Security() {
  const { t } = useTranslation()

  return (
    <>
      <SettingsGroup label={t('Unlock')}>
        <MasterPasswordRow />
        <BiometricRow />
        <ReentryRow />
      </SettingsGroup>
      <RecoveryKit />
      <SessionGroup />
      <ScreenCaptureGroup />
      <IconsGroup />
      <GeneratorGroup />
    </>
  )
}
