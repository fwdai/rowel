import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { confirmMasterPassword } from '@/api/auth'
import { describeError, isTooManyAttempts } from '@/api/errors'
import { closePasswordConfirm, showNotice } from '@/store'
import { cx } from '@/utils/cx'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import { inputClass } from '@/components/elements/formStyles'
import { verbatimInput } from '@/components/elements/inputProps'
import { useRetryAfter } from '@/hooks/useRetryAfter'

/**
 * The password, checked by Rust as the master password — against the main
 * lockbox, whichever one is open — and recorded once it is right. A wrong one
 * counts against the main lockbox's unlock backoff, so the countdown is the
 * lock screen's; the field is emptied as soon as it is sent, as
 * `PasswordChanged` does.
 */
export default function Form() {
  const { t } = useTranslation()
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [retryAfter, setRetryAfter] = useRetryAfter()
  const locked = retryAfter > 0

  const message = locked
    ? t('Too many failed attempts. Try again in {{seconds}}s', { seconds: retryAfter })
    : error

  const submit = () => {
    if (!password || busy || locked) return
    const typed = password
    setPassword('')
    setBusy(true)
    setError(null)
    confirmMasterPassword(typed)
      .then(() => {
        closePasswordConfirm()
        showNotice(t('Master password confirmed'))
      })
      .catch((err: unknown) => {
        if (isTooManyAttempts(err)) setRetryAfter(err.retryAfterSecs)
        else setError(describeError(err) || t('Something went wrong'))
      })
      .finally(() => setBusy(false))
  }

  return (
    <>
      <input
        type="password"
        name="confirm_password"
        {...verbatimInput}
        aria-label={t('Master password')}
        placeholder={t('Master password')}
        data-testid="password-confirm-input"
        className={cx(inputClass, 'mt-2', message && 'border-bad')}
        aria-invalid={!!message}
        value={password}
        disabled={busy || locked}
        onChange={event => {
          setError(null)
          setPassword(event.target.value)
        }}
        onKeyDown={event => event.key === 'Enter' && submit()}
      />
      {message && (
        <Note tone="bad" testid="password-confirm-error">
          {message}
        </Note>
      )}
      <div className="mt-2 flex gap-2">
        <Button
          variant="pale"
          size="md"
          onClick={closePasswordConfirm}
          testid="password-confirm-dismiss"
        >
          {t('Not now')}
        </Button>
        <Button
          size="md"
          onClick={submit}
          disabled={!password || locked}
          loading={busy}
          testid="password-confirm-submit"
        >
          {t('Confirm')}
        </Button>
      </div>
    </>
  )
}
