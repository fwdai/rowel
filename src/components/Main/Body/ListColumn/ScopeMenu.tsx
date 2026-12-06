import type { ReactNode } from 'react'
import {
  Dropdown,
  DropdownCheck,
  DropdownGlyph,
  DropdownItem,
  DropdownLabel,
  DropdownMeta,
  DropdownSeparator
} from '@/components/elements/Dropdown'

interface Row {
  label: string
  glyph: ReactNode
  /** How many the scope holds, or a dash where there is no figure to give. */
  count: number | string
}

export interface ScopeOption<T extends string> extends Row {
  value: T
}

/** What the title hands whichever menu it opens. */
export interface ScopeProps {
  onClose: () => void
  /**
   * The room there is under the title, in px (`menuRoom`). The options scroll
   * inside it rather than run off the screen: a phone on its side has less
   * height than the menu wants.
   */
  room?: number
}

interface Props<T extends string> extends ScopeProps {
  /** The view with nothing narrowed. */
  all: Row
  /** Names the options under it, where they want a name. */
  heading?: string
  options: ScopeOption<T>[]
  /** What the list is narrowed to, or null for all of it. */
  value: T | null
  onPick: (value: T | null) => void
}

// The most the options take before they scroll, where there is room to spare.
const MAX_HEIGHT = 360

// The menu the list's title opens: everything the view holds, then each way to
// narrow it, with how many it would show. One menu for every view that can be
// narrowed — All Items by kind (`KindScope`), Health by issue
// (`Health/List/IssueScope`) — so they are narrowed the same way.
export default function ScopeMenu<T extends string>({
  all,
  heading,
  options,
  value,
  onPick,
  onClose,
  room = MAX_HEIGHT
}: Props<T>) {
  const pick = (next: T | null) => {
    onPick(next)
    onClose()
  }

  return (
    <div className="absolute left-0 top-full z-20 mt-1.5 w-[256px]">
      <Dropdown onBlur={onClose} className="w-full" listMaxHeight={Math.min(room, MAX_HEIGHT)}>
        <DropdownItem testid="scope-option-all" checked={value === null} onClick={() => pick(null)}>
          <DropdownGlyph>{all.glyph}</DropdownGlyph>
          <span className="min-w-0 flex-1 truncate font-medium">{all.label}</span>
          <DropdownMeta testid="scope-option-all-count">{all.count}</DropdownMeta>
          <DropdownCheck on={value === null} />
        </DropdownItem>
        <DropdownSeparator />
        {heading && <DropdownLabel>{heading}</DropdownLabel>}
        {options.map(option => {
          const current = option.value === value
          return (
            <DropdownItem
              key={option.value}
              testid={`scope-option-${option.value}`}
              checked={current}
              className={option.count === 0 && !current ? 'opacity-45' : undefined}
              onClick={() => pick(option.value)}
            >
              <DropdownGlyph>{option.glyph}</DropdownGlyph>
              <span className="min-w-0 flex-1 truncate">{option.label}</span>
              <DropdownMeta testid={`scope-option-${option.value}-count`}>{option.count}</DropdownMeta>
              <DropdownCheck on={current} />
            </DropdownItem>
          )
        })}
      </Dropdown>
    </div>
  )
}
