import { useTranslation } from 'react-i18next'
import type { AutoBackupFailure, AutoBackupStatus } from '@/api/backup'
import type { TKey } from '@/i18n'
import { useDates } from '@/hooks/useDates'
import Note from '@/components/elements/Note'
import { ROW_HAIRLINE } from '@/components/elements/tokens'
import { cx } from '@/utils/cx'

const WHY: Record<AutoBackupFailure, TKey> = {
  folderMissing: 'The last automatic backup failed: the folder is missing.',
  folderUnwritable: 'The last automatic backup failed: the folder cannot be written to.',
  failed: 'The last automatic backup failed.'
}

// The open lockbox's last automatic backup: when it was made, or why the last
// try did not get one into the folder. Said here and nowhere else — a failed
// backup raises no dialog and stops nothing.
export default function LastRun({ status }: { status: AutoBackupStatus }) {
  const { t } = useTranslation()
  const { relativeLong } = useDates()

  return (
    <div className={cx('px-4 py-3', ROW_HAIRLINE)}>
      {status.failed ? (
        <Note tone="bad" testid="settings-auto-backup-failed">
          {t(WHY[status.failed])}
        </Note>
      ) : (
        <Note testid="settings-auto-backup-last">
          {status.lastAt
            ? t('Last automatic backup {{when}}', { when: relativeLong(status.lastAt) })
            : t('No automatic backup yet')}
        </Note>
      )}
    </div>
  )
}
