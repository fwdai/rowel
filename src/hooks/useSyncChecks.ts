import { useEffect } from 'react'
import { syncCheck } from '@/api/sync'
import { useApp } from '@/store'

/** How often an open vault looks for another device's changes on its own. */
export const CHECK_INTERVAL_MS = 15 * 60_000

/** The least time between two looks, however often the window comes back. */
export const CHECK_THROTTLE_MS = 60_000

/**
 * Pull another device's changes without a write here to carry them: while the
 * unlocked vault syncs to an account, a look every `CHECK_INTERVAL_MS` and
 * whenever the window comes back to the front (focus on desktop, a phone app
 * returning to the foreground), never more than one per `CHECK_THROTTLE_MS`.
 * The look is the backend's (`syncCheck`): the pack's revision compared, and a
 * whole run only when the account moved.
 *
 * Mounted with the unlocked vault, so the lock that unmounts it stops every
 * timer — the backend refuses a look without a key regardless. The unlock has
 * just synced, which is why the first look waits out the throttle from mount.
 */
export function useSyncChecks() {
  const configured = useApp(state => state.sync.configured)

  useEffect(() => {
    if (!configured) return
    let last = Date.now()
    const check = () => {
      const now = Date.now()
      if (now - last < CHECK_THROTTLE_MS) return
      last = now
      void syncCheck().catch(() => {})
    }
    const shown = () => {
      if (document.visibilityState === 'visible') check()
    }
    const timer = setInterval(check, CHECK_INTERVAL_MS)
    window.addEventListener('focus', check)
    document.addEventListener('visibilitychange', shown)
    return () => {
      clearInterval(timer)
      window.removeEventListener('focus', check)
      document.removeEventListener('visibilitychange', shown)
    }
  }, [configured])
}
