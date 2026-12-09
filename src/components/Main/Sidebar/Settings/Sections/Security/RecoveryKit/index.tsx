import { useTranslation } from 'react-i18next'
import { useApp } from '@/store'
import SettingsGroup from '@/components/elements/SettingsGroup'
import CreateRow from './CreateRow'
import KitRow from './KitRow'

/**
 * Settings › Security › Recovery: the vault's recovery kit, made, replaced
 * or removed from here. Left out for a vault whose main lockbox cannot have
 * one (a legacy key scheme).
 */
export default function RecoveryKit() {
  const { t } = useTranslation()
  const kit = useApp(state => state.status?.recoveryKit)
  if (!kit || kit.state === 'unsupported') return null

  return (
    <SettingsGroup label={t('Recovery')}>
      {kit.state === 'kit' ? <KitRow createdAt={kit.createdAt} /> : <CreateRow />}
    </SettingsGroup>
  )
}
