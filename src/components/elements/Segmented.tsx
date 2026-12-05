import { cx } from '@/utils/cx'
import { useRadioNav } from '@/hooks/useRadioNav'

interface Option<T extends string> {
  value: T
  label: string
  // A quiet figure after the label: how many the segment holds.
  meta?: string | number
}

interface Props<T extends string> {
  options: Option<T>[]
  value: T
  onChange: (value: T) => void
  // Names the radiogroup for screen readers — usually the row's own label,
  // which is otherwise only visually associated with the control.
  name?: string
  testidPrefix?: string
  /**
   * The segments span the width they are given, and where a language's
   * labels will not fit it on one line they wrap in rows of two — an odd
   * count's spare segment rides with the first row, so no line is one
   * segment left over — rather than truncate.
   */
  wrap?: boolean
  className?: string
}

// Rows of two, in order, so arrows and Tab still walk them as one row. An odd
// count leads with a row of three: the first label is the short one ("All").
const rows = <T,>(items: T[]): T[][] => {
  const lead = 2 + (items.length % 2)
  const rest = items.slice(lead)
  return [
    items.slice(0, lead),
    ...rest.flatMap((_, index) => (index % 2 === 0 ? [rest.slice(index, index + 2)] : []))
  ]
}

// THE two-to-six-way switch (generator mode, timeout, theme): a tile trough
// with the active segment raised on the lens — the same "you are here" key the
// rail and the phone tab bar use, so a chosen segment is a place rather than a
// wash of accent. Labels arrive already translated. On the phone it spans its
// row with the segments sharing the width, as the system's does, and where a
// finger is a pointer the segments are 44px tall.
export default function Segmented<T extends string>({
  options,
  value,
  onChange,
  name,
  testidPrefix,
  wrap = false,
  className
}: Props<T>) {
  // Destructured rather than kept as one `nav` object: reading `nav.ref` in the
  // render body is a ref access as far as `react-hooks/refs` is concerned.
  const { ref, onKeyDown } = useRadioNav(
    options.map(option => option.value),
    value,
    onChange
  )
  // With no segment active — an unset row, a value the options do not name —
  // the first one holds the tab stop, or the group could not be reached at all.
  const selected = options.some(option => option.value === value)

  const segment = (option: Option<T>, index: number) => {
    const active = option.value === value
    return (
      <button
        key={option.value}
        type="button"
        role="radio"
        aria-checked={active}
        tabIndex={active || (!selected && index === 0) ? 0 : -1}
        data-testid={testidPrefix && `${testidPrefix}-${option.value}`}
        onClick={() => onChange(option.value)}
        className={cx(
          'h-[26px] cursor-pointer whitespace-nowrap rounded-sm px-2.5 text-base tabular-nums transition-[color,background-color,box-shadow] any-pointer-coarse:h-11',
          wrap && 'flex-1',
          active ? 'bg-lens font-medium text-text shadow-lens' : 'text-text2 hover:text-text'
        )}
      >
        {option.label}
        {/* A real space before the figure, so the name a reader hears is
            "Breached 2" and not "Breached2". */}
        {option.meta !== undefined && (
          <>
            {' '}
            <span
              data-testid={testidPrefix && `${testidPrefix}-${option.value}-count`}
              className="ml-0.5 font-normal opacity-60"
            >
              {option.meta}
            </span>
          </>
        )}
      </button>
    )
  }

  return (
    <div
      ref={ref}
      role="radiogroup"
      aria-label={name}
      onKeyDown={onKeyDown}
      className={cx(
        'flex gap-0.5 rounded-lg bg-tile p-[3px] max-md:w-full max-md:[&>button]:flex-1',
        wrap && 'w-full flex-wrap',
        className
      )}
    >
      {wrap
        ? // A row too long for the width wraps within itself rather than clip.
          rows(options).map(row => (
            <div key={row[0].value} className="flex flex-auto flex-wrap gap-0.5">
              {row.map(option => segment(option, options.indexOf(option)))}
            </div>
          ))
        : options.map(segment)}
    </div>
  )
}
