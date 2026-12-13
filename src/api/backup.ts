import { call } from './client'

/** Why the last automatic backup did not land in the folder. */
export type AutoBackupFailure = 'folderMissing' | 'folderUnwritable' | 'failed'

/**
 * Automatic backups as Settings shows them (desktop): the switch, the folder
 * they go to, and how the open lockbox's last one went.
 */
export interface AutoBackupStatus {
  /**
   * Which state of things this is: it moves with every change to the rest, so
   * of two answers the later one is kept (`newer`), whichever arrived last.
   */
  seq: number
  enabled: boolean
  folder: string
  /** When the last one was written (RFC3339); null before the first. */
  lastAt: string | null
  /** Why the last try failed, until one works. */
  failed: AutoBackupFailure | null
}

export const autoBackupStatus = (): Promise<AutoBackupStatus> => call('auto_backup_status')

/** On, the open lockbox is looked at at once. */
export const setAutoBackup = (enabled: boolean): Promise<AutoBackupStatus> =>
  call('auto_backup_set_enabled', { enabled })

/** The OS folder dialog, opened by Rust; a dismissed one changes nothing. */
export const chooseAutoBackupFolder = (): Promise<AutoBackupStatus> =>
  call('auto_backup_choose_folder')
