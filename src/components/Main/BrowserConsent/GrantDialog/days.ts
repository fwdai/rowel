import {
  MAX_STANDING_DAYS,
  MIN_STANDING_DAYS,
  type AskTarget,
  type GrantMode
} from '@/api/browser'

/**
 * A number of days as the field holds it, brought back into the range a rule
 * may have. Anything that is not a number — the field emptied mid-edit —
 * falls back to what it was.
 */
export const clampDays = (value: number, fallback: number): number =>
  Number.isFinite(value)
    ? Math.min(MAX_STANDING_DAYS, Math.max(MIN_STANDING_DAYS, Math.round(value)))
    : clampDays(fallback, MIN_STANDING_DAYS)

/**
 * Whether a yes in `mode` for `target` may be kept as a standing rule, so the
 * dialog offers days: every mode but `body`, and every place but an SSH
 * signature nothing vouched for. What an endpoint does with data it is sent
 * is the endpoint's, and a signature for no known purpose could be for
 * anything, so each is asked for — and Rust refuses days for either whatever
 * a dialog sends (`Mode::may_stand`, `Target::may_stand`).
 */
export const offersDays = (mode: GrantMode, target: AskTarget | undefined): boolean =>
  mode !== 'body' && target?.kind !== 'sshUnverified'
