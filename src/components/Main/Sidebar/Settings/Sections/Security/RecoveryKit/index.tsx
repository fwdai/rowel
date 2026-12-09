import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useApp } from '@/store'
import Note from '@/components/elements/Note'
import SettingsGroup from '@/components/elements/SettingsGroup'
import CreateRow from './CreateRow'
import KitRow from './KitRow'

/**
 * Settings › Security › Recovery: the vault's recovery kit, made, replaced
 * or removed from here. Left out for a vault whose main lockbox cannot have
 * one (a legacy key scheme).
 *
 * The warning that a replace or a remove left some lockboxes as they were is
 * kept here, not in the row that asked: a remove swaps that row for the one
 * that makes a kit, and the lockboxes left behind still answer to the old
 * code.
 */
export default function RecoveryKit() {
  const { t } = useTranslation()
  const kit = useApp(state => state.status?.recoveryKit)
  const [unchanged, setUnchanged] = useState(false)
  if (!kit || kit.state === 'unsupported') return null

  return (
    <SettingsGroup label={t('Recovery')}>
      {kit.state === 'kit' ? (
        <KitRow createdAt={kit.createdAt} onSettled={setUnchanged} />
      ) : (
        <CreateRow />
      )}
      {unchanged && (
        <Note tone="bad" testid="settings-recovery-kit-unchanged" className="px-4 pb-3.5">
          {t(
            'Some lockboxes on this device kept their own password, and their old recovery kit still opens them.'
          )}
        </Note>
      )}
    </SettingsGroup>
  )
}
