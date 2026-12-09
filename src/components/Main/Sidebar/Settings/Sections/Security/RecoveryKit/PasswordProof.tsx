import { useId, useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { describeError } from '@/api/errors'
import Button from '@/components/elements/Button'
import Field from '@/components/elements/Field'
import Note from '@/components/elements/Note'
import { inputClass } from '@/components/elements/formStyles'
import { verbatimInput } from '@/components/elements/inputProps'

interface Props {
  /** What going ahead costs, said before the password is asked for. */
  consequence?: string
  submitLabel: string
  danger?: boolean
  /** Prove the password and act; a rejection is shown under the field. */
  onSubmit: (password: string) => Promise<void>
  testid: string
}

/**
 * The master password, typed to make, replace or remove the vault's recovery
 * kit: each is something only the person who knows it may do, and Rust proves
 * it under the unlock's backoff.
 */
export default function PasswordProof({
  consequence,
  submitLabel,
  danger,
  onSubmit,
  testid
}: Props) {
  const { t } = useTranslation()
  const id = useId()
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = () => {
    if (busy || !password) return
    setBusy(true)
    setError(null)
    onSubmit(password)
      .then(() => setPassword(''))
      .catch((err: unknown) => setError(describeError(err)))
      .finally(() => setBusy(false))
  }

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter' && !event.nativeEvent.isComposing) submit()
  }

  return (
    <div className="flex max-w-sm flex-col gap-3 pt-3">
      {consequence && <Note testid={`${testid}-consequence`}>{consequence}</Note>}
      <Field id={id} label={t('Master password')}>
        <input
          id={id}
          type="password"
          data-testid={`${testid}-password`}
          {...verbatimInput}
          className={inputClass}
          value={password}
          disabled={busy}
          onChange={event => {
            setError(null)
            setPassword(event.target.value)
          }}
          onKeyDown={onKeyDown}
        />
      </Field>
      {error && (
        <Note tone="bad" testid={`${testid}-error`}>
          {error}
        </Note>
      )}
      <div>
        <Button
          variant={danger ? 'danger' : 'primary'}
          testid={`${testid}-submit`}
          loading={busy}
          disabled={!password}
          onClick={submit}
        >
          {submitLabel}
        </Button>
      </div>
    </div>
  )
}
