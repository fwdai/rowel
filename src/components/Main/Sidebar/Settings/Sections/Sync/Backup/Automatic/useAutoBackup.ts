import { useEffect, useState } from 'react'
import {
  autoBackupStatus,
  chooseAutoBackupFolder,
  setAutoBackup,
  type AutoBackupStatus
} from '@/api/backup'
import { on, EVENTS } from '@/api/events'
import { newer, refreshApp } from '@/store'

export interface AutoBackup {
  /** How they stand, or null until Rust has said. */
  status: AutoBackupStatus | null
  /** A change that did not take. */
  failed: boolean
  setEnabled: (enabled: boolean) => void
  chooseFolder: () => void
}

/**
 * Automatic backups as Rust has them, followed live: every try announces how
 * they stand (`backup:auto`), and one that lands moves the lockbox's last
 * saved backup too, which the app probe carries. A command's answer and that
 * event are two routes for the same status, so whichever way one arrives it
 * is kept only if it is not older than the one held (`newer`): turning
 * backups on starts a check whose event can land before the command's own
 * answer does.
 */
export function useAutoBackup(): AutoBackup {
  const [status, setStatus] = useState<AutoBackupStatus | null>(null)
  const [failed, setFailed] = useState(false)

  const take = (next: AutoBackupStatus) =>
    setStatus(held => (held ? newer(held, next) : next))

  useEffect(() => {
    let active = true
    autoBackupStatus()
      .then(next => active && take(next))
      .catch(() => active && setFailed(true))
    const pending = on(EVENTS.backupAuto, next => {
      take(next)
      void refreshApp()
    })
    return () => {
      active = false
      pending.then(unlisten => unlisten()).catch(() => {})
    }
  }, [])

  const apply = (change: Promise<AutoBackupStatus>) => {
    setFailed(false)
    change.then(take).catch(() => setFailed(true))
  }

  return {
    status,
    failed,
    setEnabled: enabled => apply(setAutoBackup(enabled)),
    chooseFolder: () => apply(chooseAutoBackupFolder())
  }
}
