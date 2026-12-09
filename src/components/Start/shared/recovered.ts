import { appStatus } from '@/api/app'
import type { UnlockResult } from '@/api/types'
import { showLockScreen, showNotice } from '@/store'

/**
 * A restore by recovery code makes the vault first and puts it on the new
 * master password second. When the second half fails, the vault is on disk
 * under the password that was lost, and locked, so another restore here would
 * be refused. The first run ends at the lock screen instead, with `stranded`
 * said once: the same code finishes the job there. Any other failure is the
 * form's to show.
 */
export const recovered = (
  restore: Promise<UnlockResult>,
  onRecovered: (result: UnlockResult) => Promise<void>,
  stranded: string
): Promise<void> =>
  restore.then(onRecovered, async (err: unknown) => {
    const status = await appStatus().catch(() => null)
    if (!status?.initialized) throw err
    showNotice(stranded)
    await showLockScreen()
  })
