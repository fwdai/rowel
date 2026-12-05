import { useContext, type ReactNode } from 'react'
import type { EntryMeta } from '@/api/types'
import type { Kind } from '@/kinds/types'
import { KIND_TINT } from '@/kinds/tint'
import { cx } from '@/utils/cx'
import { META } from '@/components/elements/tokens'
import { RowLayoutContext } from './layout'

// What every kind's list row component is handed (see src/kinds/*/ListRow).
export interface ContentProps {
  entry: EntryMeta
  flag?: ReactNode
}

interface Props {
  glyph: ReactNode
  title: string
  sub?: string
  flag?: ReactNode
  // Set only when the tile shows the kind's generic glyph. A favicon or card
  // brand mark is the entry's own identity and gets the neutral tile instead —
  // tinting behind real artwork would just muddy it.
  tint?: Kind['tint']
}

// Shared inner layout for every list item, whatever its kind: a rounded glyph
// tile, the title (with an optional audit flag beside it), and an optional muted
// secondary line. The kind-specific bits (which glyph, which secondary text)
// live in src/kinds so this stays a single source of truth for spacing and
// typography. The Health list rearranges the two lines (see `RowLayout`).
export default function Row({ glyph, title, sub, flag, tint }: Props) {
  const issues = useContext(RowLayoutContext) === 'issues'

  return (
    <>
      <div
        className={cx(
          // The tile grows with the row it sits in (see Item/index.tsx) — and
          // is 40px on the phone shell whatever the pointer, since the row's
          // inset rule is measured from it (16px gutter + tile + 14px gap).
          'grid h-[30px] w-[30px] flex-none place-items-center overflow-hidden rounded-lg any-pointer-coarse:h-10 any-pointer-coarse:w-10 max-md:h-10 max-md:w-10',
          tint ? KIND_TINT[tint] : 'bg-tile text-text2'
        )}
      >
        {glyph}
      </div>
      {issues ? (
        <div className="min-w-0 flex-1">
          {/* The title keeps its width and the muted line after it takes
              what is left, so a long username gives way before the name. */}
          <div className="flex items-baseline gap-1.5">
            <span
              data-testid="entry-item-title"
              className="max-w-full flex-none truncate text-base font-medium text-text max-md:text-lg"
            >
              {title}
            </span>
            {sub && <span className={`min-w-0 truncate ${META} max-md:text-base`}>{sub}</span>}
          </div>
          {flag && <div className="mt-1 flex flex-wrap items-center gap-1">{flag}</div>}
        </div>
      ) : (
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-[7px]">
            {/* The phone's row is read at arm's length: a tier up on both
                lines (16 / 13) where the desktop's list reads at 13 / 11. */}
            <span
              data-testid="entry-item-title"
              className="truncate text-base font-medium text-text max-md:text-lg"
            >
              {title}
            </span>
            {flag}
          </div>
          {sub && (
            <div className={`mt-0.5 truncate ${META} max-md:text-base`}>
              {sub}
            </div>
          )}
        </div>
      )}
    </>
  )
}
