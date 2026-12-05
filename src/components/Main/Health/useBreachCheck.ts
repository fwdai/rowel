import { usePrefs, useVault } from '@/store'
import { unansweredCount } from '@/health/score'

/**
 * Why the breach check has no answer for some passwords, for the surfaces that
 * say so. Whether a figure is shown is never decided here: the audit decides
 * that on its own (`issueCounts`), and this only explains a missing one.
 *
 * - `off`: monitoring is switched off; there is nothing to report either way.
 * - `checking`: some passwords have no answer yet and an audit is out — the
 *   one switching monitoring on asked for, say.
 * - `failed`: some passwords have no answer and nothing is out to get one —
 *   the lookup failed, most likely offline. `unchecked` says how many.
 * - `done`: every password was looked up.
 */
export type BreachCheck = 'off' | 'checking' | 'failed' | 'done'

export const useBreachCheck = (): { check: BreachCheck; unchecked: number } => {
  const monitoring = usePrefs(state => state.breachCheck)
  const unchecked = useVault(state =>
    state.audit ? unansweredCount(state.audit, 'breached') : 0
  )
  const busy = useVault(state => state.auditing)

  if (!monitoring) return { check: 'off', unchecked }
  if (unchecked === 0) return { check: 'done', unchecked }
  return { check: busy ? 'checking' : 'failed', unchecked }
}
