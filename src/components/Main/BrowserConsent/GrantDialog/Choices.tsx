import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import {
  MAX_STANDING_DAYS,
  MIN_STANDING_DAYS,
  type AskTarget,
  type GrantMode
} from '@/api/browser'
import { cx } from '@/utils/cx'
import Button from '@/components/elements/Button'
import { inputClass } from '@/components/elements/formStyles'
import { clampDays, offersDays } from './days'

/**
 * The answers: this once; for this run, when the request named one (`runHours`
 * is then the most it lasts); for N days (which writes a rule for this
 * client, this item and this place, in this mode), for every mode but the
 * body and every place nothing vouches for (`offersDays`); or no.
 * The run is the client's own word, so its note promises no more than what
 * the client marks as the same run, for at most the hours. `days` is editable
 * in place; the field commits a clamped value when it loses focus, and the
 * standing button clamps again on the way out, so Rust is never sent a length
 * it would refuse. The note under the days says what the rule would let
 * through, in the mode's own terms: a fill on a site, a header (or a token
 * in one) to an API, a value to one command while it stays the same, a
 * signature by any program on the computer; for the body, the unvouched
 * signature and the command that names no program it says instead that each
 * such grant is asked for.
 */
export default function Choices({
  mode,
  target,
  several,
  days,
  onDays,
  disabled,
  busy,
  runHours,
  onOnce,
  onRun,
  onStanding,
  onDeny
}: {
  mode: GrantMode
  target: AskTarget | undefined
  /** A secret ask naming more than one item: the rule would name them all. */
  several: boolean
  days: number
  onDays: (days: number) => void
  /** A yes is not available: a step-up ask with no password typed, or its backoff counting down. */
  disabled: boolean
  /** An answer is on its way to Rust: no other is sent, not even a no. */
  busy: boolean
  /** Set when the request named a run: the most a yes for it lasts. */
  runHours?: number
  onOnce: () => void
  onRun: () => void
  onStanding: () => void
  onDeny: () => void
}) {
  const { t } = useTranslation()
  const daysId = useId()
  const standing = offersDays(mode, target)
  const standingLabel =
    days === 1 ? t('Allow for 1 day') : t('Allow for {{days}} days', { days })
  const note =
    mode === 'sign'
      ? t(
          'Allowing for days writes a rule: any program on this computer can sign with this key for exactly this, without asking, until then. Remove it any time in Settings › Browser & agents.'
        )
      : mode === 'header' || mode === 'token'
      ? several
        ? t(
            'Allowing for days writes a rule: this client sends these items in requests to that place without asking until then. Remove it any time in Settings › Browser & agents.'
          )
        : t(
            'Allowing for days writes a rule: this client sends this item in requests to that place without asking until then. Remove it any time in Settings › Browser & agents.'
          )
      : mode === 'env'
        ? several
          ? t(
              'Allowing for days writes a rule: this client gives these items to exactly this command in this folder without asking until then, and asks again if the program or a file named on the line changes. Remove it any time in Settings › Browser & agents.'
            )
          : t(
              'Allowing for days writes a rule: this client gives this item to exactly this command in this folder without asking until then, and asks again if the program or a file named on the line changes. Remove it any time in Settings › Browser & agents.'
            )
        : t(
            'Allowing for days writes a rule: this client fills this login on this site without asking until then. Remove it any time in Settings › Browser & agents.'
          )

  return (
    <div className="mt-5 flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="md" onClick={onOnce} disabled={disabled || busy} testid="agent-grant-once">
          {t('Allow once')}
        </Button>
        {runHours !== undefined && (
          <Button
            variant="ghost"
            size="md"
            onClick={onRun}
            disabled={disabled || busy}
            testid="agent-grant-run"
          >
            {t('Allow for this run')}
          </Button>
        )}
        {standing && (
          <Button
            variant="ghost"
            size="md"
            onClick={onStanding}
            disabled={disabled || busy}
            testid="agent-grant-standing"
          >
            {standingLabel}
          </Button>
        )}
        <Button
          variant="pale"
          size="md"
          onClick={onDeny}
          disabled={busy}
          testid="agent-grant-deny"
        >
          {t('Deny')}
        </Button>
      </div>
      {standing && (
        <label htmlFor={daysId} className="flex items-center gap-2 text-sm text-text2">
          {t('Days')}
          <input
            id={daysId}
            type="number"
            inputMode="numeric"
            min={MIN_STANDING_DAYS}
            max={MAX_STANDING_DAYS}
            value={days}
            data-testid="agent-grant-days"
            onChange={event => onDays(event.target.valueAsNumber)}
            onBlur={event => onDays(clampDays(event.target.valueAsNumber, days))}
            className={cx(inputClass, 'w-20')}
          />
        </label>
      )}
      {runHours !== undefined && (
        <p className="text-sm text-text2" data-testid="agent-grant-run-note">
          {t(
            'Allowing for this run lets through what this client marks as the same run, without asking, for at most {{hours}} hours. The client decides what a run is, so the hours are the limit.',
            { hours: runHours }
          )}
        </p>
      )}
      {standing ? (
        <p className="text-sm text-text2" data-testid="agent-grant-standing-note">
          {note}
        </p>
      ) : (
        <p className="text-sm text-text2" data-testid="agent-grant-asked-each-time">
          {mode === 'sign'
            ? t(
                'Nothing says what this signature is for, so it is never kept as a rule and you are asked every time.'
              )
            : mode === 'env'
              ? t(
                  'This request does not say which program it is for, so it is never kept as a rule and you are asked again once this grant ends.'
                )
              : t(
                  'A secret sent as data is never kept as a rule, so you are asked again once this grant ends.'
                )}
        </p>
      )}
    </div>
  )
}
