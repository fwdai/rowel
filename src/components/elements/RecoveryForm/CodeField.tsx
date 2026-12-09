import { useTranslation } from 'react-i18next'
import { cx } from '@/utils/cx'
import Error from '../Error'
import { inputClass } from '../formStyles'
import { verbatimInput } from '../inputProps'

interface Props {
  value: string
  error: string | null
  disabled: boolean
  onChange: (value: string) => void
  /** Leaving the field: the code is checked for a typo there. */
  onBlur: () => void
  testid: string
}

/**
 * The recovery code as typed or pasted: any case, with or without its dashes
 * and spaces — Rust reads it as forgivingly as that, so nothing here reshapes
 * it. Monospaced and large, to be read against the sheet it came from.
 */
export default function CodeField({ value, error, disabled, onChange, onBlur, testid }: Props) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-1.5">
      <input
        data-testid={testid}
        aria-label={t('Recovery code')}
        placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
        {...verbatimInput}
        className={cx(
          inputClass,
          'h-12 text-center font-mono text-md tracking-[0.08em] uppercase placeholder:normal-case',
          error && 'border-bad'
        )}
        value={value}
        disabled={disabled}
        onChange={event => onChange(event.target.value)}
        onBlur={onBlur}
      />
      <Error error={error} />
    </div>
  )
}
