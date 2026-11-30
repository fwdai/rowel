import type { TFunction } from 'i18next'
import { describeError, errorKind } from '@/api/errors'

/**
 * What the dialog says when the check before a step-up yes did not pass, or
 * `null` when there is nothing to add: no failure, a prompt the person
 * dismissed themselves — as the lock screen treats one — or a backoff, whose
 * countdown is shown instead. A biometric prompt that did not pass comes back
 * from Rust in English diagnostics, so it is said here; a wrong password is
 * said the way the lock screen says it.
 */
export function stepUpError(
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
