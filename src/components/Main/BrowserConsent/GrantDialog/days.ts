import { MAX_STANDING_DAYS, MIN_STANDING_DAYS, type GrantMode } from '@/api/browser'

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
 * Whether a yes in `mode` may be kept as a standing rule, so the dialog
 * offers days: every mode but `body`. What an endpoint does with data it is
 * sent is the endpoint's, so each body grant is asked for — and Rust refuses
 * days for one whatever a dialog sends (`Mode::may_stand`).
 */
export const offersDays = (mode: GrantMode): boolean => mode !== 'body'
