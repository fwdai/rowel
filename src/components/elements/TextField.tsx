import type { HTMLAttributes } from 'react'
import { cx } from '@/utils/cx'
import Field from './Field'
import Note from './Note'
import { inputClass } from './formStyles'
import { verbatimInput } from './inputProps'

interface Props {
  id: string
  label: string
  type: 'url' | 'text' | 'password'
  inputMode?: HTMLAttributes<HTMLInputElement>['inputMode']
  value: string
  placeholder?: string
  /** A line under the field while it has nothing wrong with it. */
  hint?: string
  /** What is wrong with it, under the field, which is painted invalid. */
  problem?: string
  disabled: boolean
  autoFocus?: boolean
  testid: string
  onChange: (value: string) => void
  onEnter: () => void
}

/**
 * One labelled field of a form whose value is typed verbatim (an address, a
 * user name, a password), with its hint or its problem under it.
 */
export default function TextField({
  id,
  label,
  type,
  inputMode,
  value,
  placeholder,
  hint,
  problem,
  disabled,
  autoFocus,
  testid,
  onChange,
  onEnter
}: Props) {
  const below = `${id}-note`
  const note = problem ?? hint
  return (
    <Field id={id} label={label}>
      <input
        id={id}
        type={type}
        inputMode={inputMode}
        {...verbatimInput}
        autoFocus={autoFocus}
        className={cx(inputClass, problem && 'border-bad')}
        data-testid={testid}
        aria-invalid={!!problem}
        aria-describedby={note ? below : undefined}
        placeholder={placeholder}
        value={value}
        disabled={disabled}
        onChange={event => onChange(event.target.value)}
        onKeyDown={event => {
          if (event.key === 'Enter' && !event.repeat) onEnter()
        }}
      />
      {note && (
        <Note tone={problem ? 'bad' : 'muted'} testid={problem ? `${testid}-problem` : undefined}>
          <span id={below}>{note}</span>
        </Note>
      )}
    </Field>
  )
}
