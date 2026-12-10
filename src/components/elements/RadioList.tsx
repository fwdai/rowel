import type { ReactNode } from 'react'
import { cx } from '@/utils/cx'
import { useRadioNav } from '@/hooks/useRadioNav'
import { CARD, META, ROW_HAIRLINE } from './tokens'

interface Props {
  /**
   * `content` draws the option in place of its label — an item's list row, a
   * tile and two lines, laid out in the option as in the list.
   */
  options: { value: string; label: string; meta?: string; content?: ReactNode }[]
  value: string
  onChange: (value: string) => void
  name?: string
  testidPrefix?: string
}

// A single-choice list on the card surface — the long-form alternative to
// Segmented, when options need room or a meta value on the right (languages,
// timeouts, sort orders). With nothing chosen yet the first option holds the
// group's one tab stop, so the keyboard can reach it.
export default function RadioList({
  options,
  value,
  onChange,
  name,
  testidPrefix
}: Props) {
  // Destructured rather than kept as one `nav` object: reading `nav.ref` in the
  // render body is a ref access as far as `react-hooks/refs` is concerned.
  const { ref, onKeyDown } = useRadioNav(
    options.map(option => option.value),
    value,
    onChange
  )
  const unset = !options.some(option => option.value === value)

  return (
    <div
      ref={ref}
      role="radiogroup"
      aria-label={name}
      onKeyDown={onKeyDown}
      className={CARD}
    >
      {options.map((option, index) => {
        const selected = option.value === value
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            name={name}
            aria-checked={selected}
            tabIndex={selected || (unset && index === 0) ? 0 : -1}
            data-testid={testidPrefix && `${testidPrefix}-${option.value}`}
            onClick={() => onChange(option.value)}
            className={cx(
              // The card surface clips the global focus outline, so keyboard
              // focus borrows the hover treatment instead of inventing a ring
              // of its own — same trade as the dropdown menu items.
              'flex w-full cursor-pointer items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-hover focus-visible:bg-hover',
              ROW_HAIRLINE
            )}
          >
            <span
              className={cx(
                'grid h-4 w-4 flex-none place-items-center rounded-full border transition-colors',
                selected ? 'border-accent' : 'border-line2'
              )}
            >
              {selected && <span className="h-1.5 w-1.5 rounded-full bg-accent" />}
            </span>
            {option.content ?? (
              <span className="min-w-0 flex-1 truncate text-base text-text">{option.label}</span>
            )}
            {option.meta && (
              <span className={`flex-none ${META}`}>{option.meta}</span>
            )}
          </button>
        )
      })}
    </div>
  )
}
