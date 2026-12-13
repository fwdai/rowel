import { useRef, useState, type ClipboardEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { cx } from '@/utils/cx'
import type { TKey } from '@/i18n'
import { EyeGlyph, EyeOffGlyph } from '../../Main/icons'
import IconButton from '../IconButton'
import { verbatimInput } from '../inputProps'
import Mask from '../Mask'
import Suggestions from '../Suggestions'
import type { Suggestion } from '../Suggestions/match'
import { useSuggestions } from '../Suggestions/useSuggestions'
import { MASK_INPUT, VALUE_LINE } from '../tokens'
import { useField } from './context'
import CopyValue from './CopyValue'
import { requiredError } from './formats'
import FieldRow from './Row'

export interface FieldProps {
  /** Draft key, and the input's `name` — the selector the e2e suite owns. */
  name: string
  /** Untranslated row label; omit for a full-bleed row. */
  label?: TKey
  /** Blocks the save while empty and marks the row after the first attempt. */
  required?: boolean
  /** Masked until the eye is pressed, in both modes. */
  secure?: boolean
  /** The row's headline secret: 2xl, letter-spaced for reading aloud. */
  big?: boolean
  type?: string
  maxLength?: number
  placeholder?: string
  /** Editing only: the box takes the caret as it mounts — a row just added. */
  autoFocus?: boolean
  prefix?: ReactNode
  /** Trailing controls shown in both modes. */
  actions?: ReactNode
  below?: ReactNode
  /** Stored → stored, on blur (a URL gains its missing scheme). */
  normalize?: (value: string) => string
  /**
   * Stored → shown, in both modes — an ISO date read in the user's pattern.
   * Paired with `normalize`, which takes what was typed back to storage, so the
   * editor shows and accepts the same form the read view does.
   */
  format?: (value: string) => string
  /**
   * Reading only: a muted gloss after the value, from the value itself — the
   * country an alpha-3 code names. Decoration, never storage: what is shown in
   * the editor and what a press hands over are both untouched.
   */
  suffix?: (value: string) => string | undefined
  /**
   * A format complaint about a non-empty value, or ''. Held back while the
   * value is first being typed: it is shown once the box has been left, or a
   * save attempted, and from then on follows the typing.
   */
  check?: (value: string) => string
  /**
   * Editing only: values to offer back under the box as it is typed into, in
   * the order they should be offered — the usernames the vault already holds.
   * Picking one writes it as if it had been typed.
   */
  suggestions?: Suggestion[]
  /**
   * Editing only: a paste into the box, before it lands — for a field that
   * takes more than text (a screenshot of a QR code). Text it leaves alone
   * pastes as usual.
   */
  onPaste?: (event: ClipboardEvent<HTMLInputElement>) => void
}

// One field, both modes. Reading, it is the detail row it has always been:
// the value (the copy control), the reveal toggle, hidden when empty. Editing, the same
// row with the value swapped for an underlined borderless input. Every
// type-aware field in this folder is a thin wrapper around it.
export default function Field({
  name,
  label,
  required,
  secure,
  big,
  type = 'text',
  maxLength,
  placeholder,
  autoFocus,
  prefix,
  actions,
  below,
  normalize,
  format,
  suffix,
  check,
  suggestions,
  onPaste
}: FieldProps) {
  const { t } = useTranslation()
  const { value, set, editing, attempted } = useField(name)
  // Typing into dots is guesswork, so the editor starts revealed; the eye still
  // takes it back.
  const [show, setShow] = useState(editing)
  // Whether the box has been left at least once. A half-typed address is not
  // a wrong one, so the format is only judged once the user has moved on.
  const [left, setLeft] = useState(false)
  const box = useRef<HTMLInputElement>(null)
  const suggest = useSuggestions(editing ? suggestions : undefined, value, set)
  // What the row puts on screen and on the clipboard; the draft keeps `value`.
  const shown = format ? format(value) : value

  // Reading, an empty field is not a field.
  if (!editing && value === '') return null

  // Reading is error-free by construction: `attempted` is only ever true in an
  // editing session, and a format complaint is an editor's business.
  const error =
    editing && value.trim()
      ? ((left || attempted) && check?.(value)) || ''
      : requiredError(value, required, attempted)

  const masked = secure && !show
  // The editor hides its own text; a read value gets the fixed mask instead.
  const mask = masked ? MASK_INPUT : undefined
  // The headline treatment is for a secret being read, not for its mask.
  // A tier up on the phone (16px), where the desktop's 13 reads as a form; a
  // masked secret also takes the secret's tracking there, so the dots sit
  // apart the way the prototype draws them.
  const ink = cx(
    VALUE_LINE,
    big && !masked ? 'text-xl tracking-secret' : 'text-base max-md:text-lg',
    masked && 'max-md:tracking-secret'
  )
  // Nothing to gloss about a mask, and nothing to gloss while typing.
  const gloss = !editing && !masked ? suffix?.(value) : undefined

  return (
    <FieldRow
      label={label}
      prefix={prefix}
      below={below}
      error={error}
      actions={
        <>
          {actions}
          {secure && (
            <IconButton
              title={show ? t('Hide') : t('Reveal')}
              active={show}
              testid={`reveal-${name}`}
              onClick={() => setShow(!show)}
            >
              {show ? <EyeOffGlyph /> : <EyeGlyph />}
            </IconButton>
          )}
        </>
      }
    >
      {id =>
        editing ? (
          <>
            <input
              ref={box}
              id={id}
              name={name}
              type={type}
              value={shown}
              placeholder={placeholder}
              autoFocus={autoFocus}
              maxLength={maxLength}
              {...verbatimInput}
              {...suggest.input}
              style={mask}
              onPaste={onPaste}
              onChange={event => {
                set(event.target.value)
                suggest.show()
              }}
              onBlur={() => {
                setLeft(true)
                suggest.close()
                if (normalize) set(normalize(value))
              }}
              className={cx(
                ink,
                'w-full border-b bg-transparent text-text outline-none transition-colors placeholder:text-text2',
                error ? 'border-bad' : 'border-line2 focus:border-accent-line'
              )}
            />
            {suggest.shown && (
              <Suggestions
                anchor={box}
                id={suggest.listId}
                optionId={suggest.optionId}
                label={label && t(label)}
                options={suggest.options}
                typed={value}
                lit={suggest.lit}
                onLight={suggest.light}
                onPick={suggest.pick}
              />
            )}
          </>
        ) : (
          // The gloss rides alongside the value rather than inside it, so the
          // testid — and everything reading it — still holds the value alone.
          <span className="flex min-w-0 items-baseline gap-1.5">
            {/* A masked value hands over the real one, exactly as the button
                beside it already does. */}
            <CopyValue
              value={shown}
              label={label ? `${t(label)} · ${t('Copy')}` : t('Copy')}
              testid={`entry-value-${name}`}
              className={cx(ink, masked ? 'text-text2 max-md:text-text' : 'text-text')}
            >
              {masked ? <Mask /> : shown}
            </CopyValue>
            {gloss && (
              <span
                data-testid={`entry-gloss-${name}`}
                className="min-w-0 flex-none truncate text-base leading-6 text-text3 max-md:text-md">
                · {gloss}
              </span>
            )}
          </span>
        )
      }
    </FieldRow>
  )
}
