import { useId } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { describeError, errorKind } from '@/api/errors'
import { useApp } from '@/store'
import { biometryLabel } from '@/lib/biometry'
import { cx } from '@/utils/cx'
import Field from '@/components/elements/Field'
import Note from '@/components/elements/Note'
import { inputClass } from '@/components/elements/formStyles'

/**
 * What the dialog says when the check before a step-up yes did not pass, or
 * `null` when there is nothing to add: no failure, a prompt the person
 * dismissed themselves — as the lock screen treats one — or a backoff, whose
 * countdown is shown instead. A biometric prompt that did not pass comes back
 * from Rust in English diagnostics, so it is said here; a wrong password is
 * said the way the lock screen says it.
 */
function stepUpError(
  t: TFunction,
  error: unknown,
  verify: 'biometric' | 'password',
  biometry: string
): string | null {
  if (!error) return null
  const kind = errorKind(error)
  if (kind === 'cancelled' || kind === 'tooManyAttempts') return null
  if (verify === 'biometric' && kind === 'other')
    return t('{{biometry}} did not confirm it was you. Try again, or deny.', { biometry })
  return describeError(error) || t('Something went wrong')
}

/**
 * What a step-up ask adds before a yes counts. Rust decides which: the OS
 * biometric prompt where the device gates a secure store with one — it runs
 * after the answer is sent, so here it is only announced — or the master
 * password everywhere else, typed here and verified against the key the
 * lockbox is open with. A check that does not pass leaves the ask up, and
 * this says why (`error`, Rust's refusal of the last yes): the person may try
 * again, as at the lock screen, and while the lock screen's backoff counts
 * down (`retryAfter`, in seconds) the password cannot be sent. Shared by the
 * grant dialog and the card fill dialog, which says whom the password is
 * for (`passwordNote`) and names its own test ids (`testid`).
 */
export default function StepUp({
  verify,
  password,
  onPassword,
  error,
  retryAfter,
  disabled,
  passwordNote,
  testid = 'agent-grant'
}: {
  verify: 'biometric' | 'password'
  password: string
  onPassword: (password: string) => void
  error: unknown
  retryAfter: number
  /** No password can be typed: a yes is on its way, or the backoff is counting. */
  disabled: boolean
  /** What the note says the master password is for; an agent's use by default. */
  passwordNote?: string
  /** The prefix of every test id in it. */
  testid?: string
}) {
  const { t } = useTranslation()
  const id = useId()
  const biometry = t(biometryLabel(useApp(state => state.status?.biometric.type ?? 'touch')))
  const message =
    retryAfter > 0
      ? t('Too many failed attempts. Try again in {{seconds}}s', { seconds: retryAfter })
      : stepUpError(t, error, verify, biometry)

  return (
    <div className="mt-4 flex flex-col gap-3" data-testid={`${testid}-step-up`}>
      <Note testid={`${testid}-step-up-note`}>
        {verify === 'biometric'
          ? t('This item needs a second check: {{biometry}} will be asked for once you allow.', {
              biometry
            })
          : (passwordNote ??
            t('This item needs a second check: your master password, before the agent can use it.'))}
      </Note>
      {verify === 'password' && (
        <Field id={id} label={t('Master password')}>
          <input
            id={id}
            type="password"
            autoComplete="current-password"
            value={password}
            data-testid={`${testid}-password`}
            aria-invalid={!!message}
            disabled={disabled}
            onChange={event => onPassword(event.target.value)}
            className={cx(inputClass, message && 'border-bad')}
          />
        </Field>
      )}
      {message && (
        <Note tone="bad" testid={`${testid}-step-up-error`}>
          {message}
        </Note>
      )}
    </div>
  )
}
