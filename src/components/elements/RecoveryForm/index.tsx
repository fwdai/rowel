import { useState, type ChangeEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { recoveryCodeCheck } from '@/api/recovery'
import { describeError, errorKind } from '@/api/errors'
import { masterPasswordError } from '@/services/strength'
import Button from '../Button'
import Masterpass from '../Masterpass'
import PasswordStrength from '../PasswordStrength'
import CodeField from './CodeField'

interface Props {
  /**
   * Open the vault with `code` and put it on `password`. A rejection about the
   * code is shown under the code; anything else under the button.
   */
  onRecover: (code: string, password: string) => Promise<void>
  submitLabel: string
  testid: string
}

// The rejections that are about the code itself, shown under it.
const CODE_KINDS = ['recoveryCodeMalformed', 'recoveryCodeTypo', 'recoveryCodeWrong', 'noRecoveryKit']

/**
 * The recovery code and the master password that replaces the lost one: what
 * the lock screen's "Forgot password?" asks, and a restore by code. A typo in
 * the code is caught by Rust's checksum when the field is left, before
 * anything is tried with it; the new password meets the bar every master
 * password set in the app meets (`masterPasswordError`), typed twice.
 */
export default function RecoveryForm({ onRecover, submitLabel, testid }: Props) {
  const { t } = useTranslation()
  const [code, setCode] = useState('')
  const [codeError, setCodeError] = useState<string | null>(null)
  const [password, setPassword] = useState('')
  const [passwordError, setPasswordError] = useState<string | null>(null)
  const [confirmation, setConfirmation] = useState('')
  const [mismatch, setMismatch] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const checkCode = () =>
    recoveryCodeCheck(code).then(
      () => true,
      (err: unknown) => {
        setCodeError(describeError(err))
        return false
      }
    )

  const submit = async () => {
    if (busy) return
    setError(null)
    if (!(await checkCode())) return
    const weak = await masterPasswordError(password, t).catch(() => null)
    if (weak) return setPasswordError(weak)
    if (password !== confirmation) return setMismatch(t('Passwords do not match'))
    setBusy(true)
    onRecover(code, password).catch((err: unknown) => {
      setBusy(false)
      const message = describeError(err) || t('Something went wrong')
      if (CODE_KINDS.includes(errorKind(err) ?? '')) setCodeError(message)
      else setError(message)
    })
  }

  return (
    <div data-testid={testid} className="flex flex-col gap-3">
      <CodeField
        value={code}
        error={codeError}
        disabled={busy}
        testid={`${testid}-code`}
        onChange={value => {
          setCodeError(null)
          setCode(value)
        }}
        onBlur={() => void (code.trim() && checkCode())}
      />
      <Masterpass
        placeholder={t('New master password')}
        testid={`${testid}-password`}
        autoFocus={false}
        invalid={!!passwordError}
        disabled={busy}
        onChange={(event: ChangeEvent<HTMLInputElement>) => {
          setPasswordError(null)
          setPassword(event.currentTarget.value)
        }}
      />
      <div className="px-1">
        <PasswordStrength password={password} error={passwordError} />
      </div>
      <Masterpass
        placeholder={t('Type it once more')}
        testid={`${testid}-confirm`}
        autoFocus={false}
        error={mismatch}
        disabled={busy}
        onEnter={() => void submit()}
        onChange={(event: ChangeEvent<HTMLInputElement>) => {
          setMismatch(null)
          setConfirmation(event.currentTarget.value)
        }}
      />
      {error && (
        <p data-testid={`${testid}-error`} className="text-center text-sm text-bad">
          {error}
        </p>
      )}
      <div className="mt-3">
        <Button block testid={`${testid}-submit`} loading={busy} onClick={() => void submit()}>
          {submitLabel}
        </Button>
      </div>
    </div>
  )
}
