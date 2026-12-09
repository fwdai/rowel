import { useTranslation } from 'react-i18next'
import Note from '@/components/elements/Note'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { CARD } from '@/components/elements/tokens'
import { DiskGlyph } from '@/components/Main/icons'
import { cx } from '@/utils/cx'
import FolderRow from './FolderRow'
import LastRun from './LastRun'
import { useAutoBackup } from './useAutoBackup'

// Back up automatically (desktop): the switch, the folder, and, while it is
// on, how the open lockbox's last one went. Rust does the backing up — on
// unlock and every hour — and says how each try went; this mirrors it.
export default function Automatic() {
  const { t } = useTranslation()
  const { status, failed, setEnabled, chooseFolder } = useAutoBackup()
  const label = t('Back up automatically')

  return (
    <div className="mb-7">
      {status && (
        <div className={CARD} data-testid="settings-auto-backup">
          <SettingsRow
            icon={<DiskGlyph size={16} />}
            iconActive={status.enabled}
            label={label}
            description={t(
              'Once a day while the lockbox changes, into a folder on this computer. The ten newest of each lockbox are kept.'
            )}
            control={
              <Toggle
                name="autoBackup"
                checked={status.enabled}
                onChange={setEnabled}
                aria-label={label}
                testid="settings-auto-backup-toggle"
              />
            }
          />
          <FolderRow folder={status.folder} onChange={chooseFolder} />
          {status.enabled && <LastRun status={status} />}
        </div>
      )}
      {failed && (
        <Note tone="bad" className={cx(status && 'mt-2')} testid="settings-auto-backup-error">
          {t('Could not save. Please try again.')}
        </Note>
      )}
    </div>
  )
}
