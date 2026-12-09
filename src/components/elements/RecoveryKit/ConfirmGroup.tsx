import { useId, useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { recoveryKitConfirm } from '@/api/recovery'
import { describeError } from '@/api/errors'
import { cx } from '@/utils/cx'
import Button from '../Button'
import Note from '../Note'
import { inputClass } from '../formStyles'
import { verbatimInput } from '../inputProps'

interface Props {
  /** Which group, 1 to 6, Rust asked for. */
  group: number
  /** The kit is written: every lockbox has it. */
  onConfirmed: () => void
  /** Back to the code, which is still waiting in Rust. */
  onBack: () => void
  /** A confirmation is on its way to Rust, or has come back refused. */
  onBusy?: (busy: boolean) => void
}

/**
 * The step that makes the kit real: one group of the code typed back, from
 * wherever the user wrote it down. Only a match writes anything; a mismatch
 * keeps the code waiting and says so, and Back shows it again.
 */
export default function ConfirmGroup({ group, onConfirmed, onBack, onBusy }: Props) {
  const { t } = useTranslation()
  const id = useId()
  const [value, setValue] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const confirm = () => {
    if (busy || !value.trim()) return
    setBusy(true)
    onBusy?.(true)
    setError(null)
    recoveryKitConfirm(value)
      .then(onConfirmed)
      .catch((err: unknown) => {
        setBusy(false)
        onBusy?.(false)
        setError(describeError(err))
      })
  }

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter' && !event.nativeEvent.isComposing) confirm()
  }

  return (
    <div className="flex flex-col gap-3">
      <label htmlFor={id} className="text-base text-text">
        {t('Type group {{group}} of your code, from what you wrote down.', { group })}
      </label>
      <input
        id={id}
        data-testid="recovery-kit-confirm-input"
        {...verbatimInput}
        autoFocus
        maxLength={12}
        className={cx(
          inputClass,
          'h-12 max-w-[14rem] text-center font-mono text-xl tracking-[0.2em] uppercase',
          error && 'border-bad'
        )}
        value={value}
        disabled={busy}
        onChange={event => {
          setError(null)
          setValue(event.target.value)
        }}
        onKeyDown={onKeyDown}
      />
      {error && (
        <Note tone="bad" testid="recovery-kit-confirm-error">
          {error}
        </Note>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Button testid="recovery-kit-confirm" loading={busy} onClick={confirm}>
          {t('Confirm and save kit')}
        </Button>
        <Button variant="pale" testid="recovery-kit-show-again" disabled={busy} onClick={onBack}>
          {t('Show the code again')}
        </Button>
      </div>
    </div>
  )
}
