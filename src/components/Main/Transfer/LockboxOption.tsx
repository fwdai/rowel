import Monogram from '@/components/elements/Monogram'

interface Props {
  id: string
  label: string
  // The tile colour it was given, if any (a palette key).
  color?: string
  // The line under the name, already translated: its size, or what is under way.
  about?: string
  disabled: boolean
  onPick: () => void
}

// One lockbox to send the items to: its tile, its name, and its size under it,
// as the lockbox picker on the lock screen draws one.
export default function LockboxOption({ id, label, color, about, disabled, onPick }: Props) {
  return (
    <button
      type="button"
      data-testid={`transfer-target-${id}`}
      disabled={disabled}
      onClick={onPick}
      className="flex min-h-11 w-full flex-none cursor-pointer items-center gap-2.5 rounded-[7px] px-[9px] py-[7px] text-left text-base text-text hover:bg-hover focus-visible:bg-hover focus-visible:outline-none disabled:cursor-default disabled:opacity-60 disabled:hover:bg-transparent"
    >
      <Monogram name={label} seed={id} color={color} size={32} fontSize={14} />
      <span className="flex min-w-0 flex-1 flex-col gap-0.5 leading-tight">
        <span className="truncate text-[13.5px] font-medium text-text">{label}</span>
        {about && <span className="truncate text-[12px] text-text2">{about}</span>}
      </span>
    </button>
  )
}
