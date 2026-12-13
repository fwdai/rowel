import { cx } from '@/utils/cx'
import { META } from '@/components/elements/tokens'
import Toggle from '@/components/elements/Toggle'

interface Props {
  label: string
  /** The plain-language consequence of the switch, under its label. */
  note: string
  name: string
  value: boolean
  onChange: (next: boolean) => void
  disabled?: boolean
  testid: string
}

// One of a lockbox's own switches, in the edit form's card: the label and
// what it means on the left, the toggle on the right.
export default function SwitchRow({ label, note, name, value, onChange, disabled, testid }: Props) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <div className="text-base text-text">{label}</div>
        <div className={cx(META, 'mt-0.5')}>{note}</div>
      </div>
      <Toggle
        name={name}
        checked={value}
        disabled={disabled}
        onChange={onChange}
        aria-label={label}
        testid={testid}
      />
    </div>
  )
}
