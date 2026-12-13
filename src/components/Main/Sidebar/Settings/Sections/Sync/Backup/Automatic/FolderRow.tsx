import { useTranslation } from 'react-i18next'
import Button from '@/components/elements/Button'
import SettingsRow from '@/components/elements/SettingsRow'
import { FolderGlyph } from '@/components/Main/icons'

// Where automatic backups go, and the way to send them elsewhere: the OS
// folder dialog, which Rust opens, so the path is only ever one it answered.
export default function FolderRow({ folder, onChange }: { folder: string; onChange: () => void }) {
  const { t } = useTranslation()

  return (
    <SettingsRow
      icon={<FolderGlyph size={16} />}
      label={t('Backup folder')}
      description={
        <span className="block truncate" title={folder} data-testid="settings-auto-backup-folder">
          {folder}
        </span>
      }
      control={
        <Button variant="pale" size="md" onClick={onChange} testid="settings-auto-backup-change">
          {t('Change…')}
        </Button>
      }
    />
  )
}
