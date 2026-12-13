import type { HTMLAttributes, KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import type { ExtraField } from '@/api/types'
import { useDates } from '@/hooks/useDates'
import { cx } from '@/utils/cx'
import { verbatimInput } from '../../../inputProps'
import { MASK_INPUT } from '../../../tokens'
import { normalizeUrl } from '../../formats'
import { grow } from '../../grow'
import type { FieldType } from '../types'
import { blockInk, BOX, ink } from './ink'

interface Props {
  field: ExtraField
  type: FieldType
  /** Position in the list: what the box is named by. */
  index: number
  /** Typed into dots, like a password. */
  masked: boolean
  /** Several lines: a multiline value, or a secret its template wraps. */
  block: boolean
  onChange: (next: ExtraField) => void
  /** Enter on a one-line box appends a row; offered only on the last one. */
  onAppend?: () => void
}

// What each type asks the keyboard for: the phone's address and number pads,
// and a URL's slash and dot keys. A date is typed in the user's pattern, which
// a number pad cannot always spell.
const KEYBOARD: Partial<
  Record<FieldType, { type?: string; inputMode?: HTMLAttributes<HTMLInputElement>['inputMode'] }>
> = {
  email: { type: 'email' },
  phone: { type: 'tel' },
  url: { inputMode: 'url' }
}

const PLACEHOLDER: Partial<Record<FieldType, string>> = {
  email: 'name@example.com',
  url: 'example.com'
}

/**
 * A custom field's value box, cut to its type. A date is shown and typed in
 * the user's pattern and stored ISO, as `DateField` does; a URL gains its
 * missing scheme on leaving the box, as `UrlField`'s does. A value of several
 * lines is a text area that grows with it and takes Enter as a new line.
 */
export default function Editor({ field, type, index, masked, block, onChange, onAppend }: Props) {
  const { t } = useTranslation()
  const { format, formatDate, toIsoDate } = useDates()
  const name = `extra-value-${index}`
  const write = (value: string) => onChange({ ...field, value })
  const style = masked ? MASK_INPUT : undefined

  if (block)
    return (
      <textarea
        name={name}
        value={field.value}
        rows={1}
        aria-label={t('Value')}
        placeholder={t('Value')}
        {...verbatimInput}
        ref={grow}
        style={style}
        onChange={event => {
          grow(event.currentTarget)
          write(event.target.value)
        }}
        className={cx(
          blockInk(masked),
          'resize-none overflow-hidden text-text placeholder:text-text2',
          BOX
        )}
      />
    )

  const date = type === 'date'

  // Enter is inert in the editor (only ⌘⏎ saves), so the last row can spend it
  // on the next one — filling a list never needs the mouse.
  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key !== 'Enter' || !onAppend) return
    event.preventDefault()
    onAppend()
  }

  const leave = () => {
    const stored = date ? toIsoDate(field.value) : type === 'url' ? normalizeUrl(field.value) : field.value
    if (stored !== field.value) write(stored)
  }

  return (
    <input
      name={name}
      value={date ? formatDate(field.value) : field.value}
      aria-label={t('Value')}
      placeholder={date ? format : (PLACEHOLDER[type] ?? t('Value'))}
      maxLength={date ? 10 : undefined}
      {...verbatimInput}
      {...KEYBOARD[type]}
      style={style}
      onChange={event => write(event.target.value)}
      onBlur={leave}
      onKeyDown={onKeyDown}
      className={cx(ink(masked), 'text-text placeholder:text-text2', BOX)}
    />
  )
}
