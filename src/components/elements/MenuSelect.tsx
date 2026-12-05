import { useRef, useState } from 'react'
import { cx } from '@/utils/cx'
import { menuRoom, type MenuRoom } from '@/utils/menuRoom'
import { ChevronDownGlyph } from '@/components/Main/icons'
import { Dropdown, DropdownCheck, DropdownItem } from './Dropdown'
import { META } from './tokens'

interface Option<T extends string> {
  value: T
  label: string
  // Grey, on the right of the label: a locale code, a pattern, a count.
  meta?: string | number
}

interface Props<T extends string> {
  // The accessible name; the trigger reads as "<label>: <current option>".
  label: string
  options: Option<T>[]
  value: T
  onChange: (value: T) => void
  // `<prefix>-trigger` on the trigger, `<prefix>-<value>` on each item.
  testidPrefix?: string
  /**
   * A quiet trigger as wide as its words, for a title row: no field around
   * it, and the menu hangs from its right edge on the phone as well.
   */
  compact?: boolean
}

const FIELD =
  'h-9 w-[236px] max-w-full gap-2 rounded-sm border border-line2 bg-field px-3 text-text hover:border-accent-line max-md:h-11 max-md:w-full'
const COMPACT =
  'h-8 gap-1.5 rounded-sm px-2 text-text2 hover:bg-hover hover:text-text any-pointer-coarse:h-11'

// A single choice from a field-shaped trigger naming the current option, opening
// a menu of all of them. For options too many or too wide to sit side by side.
// On the phone the field spans its row and the menu spans the field; wherever
// it is, the menu opens to the side of the field with more room inside what
// scrolls around it, and is capped to that room, so it never runs off an edge.
export default function MenuSelect<T extends string>({
  label,
  options,
  value,
  onChange,
  testidPrefix,
  compact = false
}: Props<T>) {
  const [open, setOpen] = useState(false)
  const [side, setSide] = useState<MenuRoom>()
  const trigger = useRef<HTMLButtonElement>(null)
  const current = options.find(option => option.value === value)

  const toggle = () => {
    if (!open && trigger.current) setSide(menuRoom(trigger.current))
    setOpen(!open)
  }

  const pick = (next: T) => {
    setOpen(false)
    trigger.current?.focus()
    onChange(next)
  }

  return (
    <div className={cx('relative', compact ? 'flex-none' : 'max-md:w-full')}>
      <button
        ref={trigger}
        type="button"
        data-testid={testidPrefix && `${testidPrefix}-trigger`}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`${label}: ${current?.label ?? value}`}
        onClick={toggle}
        className={cx(
          'flex cursor-pointer items-center text-base font-medium transition-colors',
          compact ? COMPACT : FIELD
        )}
      >
        <span className={cx('min-w-0 truncate text-left', !compact && 'flex-1')}>
          {current?.label ?? value}
        </span>
        {current?.meta !== undefined && <span className={META}>{current.meta}</span>}
        <ChevronDownGlyph className="flex-none text-text2" />
      </button>
      {open && (
        <Dropdown
          onBlur={() => setOpen(false)}
          className={cx(
            'right-0 w-[260px]',
            !compact && 'max-md:left-0 max-md:w-auto',
            side?.up ? 'bottom-full mb-1 origin-bottom' : 'top-full mt-1'
          )}
          listMaxHeight={side?.room}
        >
          {options.map(option => (
            <DropdownItem
              key={option.value}
              checked={option.value === value}
              testid={testidPrefix && `${testidPrefix}-${option.value}`}
              onClick={() => pick(option.value)}
            >
              <span className="min-w-0 flex-1 truncate text-text">{option.label}</span>
              {option.meta !== undefined && <span className={META}>{option.meta}</span>}
              <DropdownCheck on={option.value === value} />
            </DropdownItem>
          ))}
        </Dropdown>
      )}
    </div>
  )
}
