import { usePrefs, useVault } from '@/store'
import { uncheckedCount } from '@/health/score'

/**
 * How far the breach check got, so no surface calls a lockbox clean that was
 * never looked up:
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
  const unchecked = useVault(state => (state.audit ? uncheckedCount(state.audit) : 0))
  const busy = useVault(state => state.audits > 0)

  if (!monitoring) return { check: 'off', unchecked }
  if (unchecked === 0) return { check: 'done', unchecked }
  return { check: busy ? 'checking' : 'failed', unchecked }
}
