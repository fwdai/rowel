import type { EntryMeta } from '@/api/types'
import { kindOf } from '@/kinds'
import { useDates } from '@/hooks/useDates'
import { StarGlyph } from '@/components/Main/icons'
import { stampOf } from '@/components/Main/Body/List/order'
import { META } from './tokens'

/**
 * An item as the main list draws its rows — its kind's tile and two lines, the
 * star, when it last changed — from list metadata alone, for a surface that
 * lists items outside the list: another lockbox's results, the ⌘K palette. No
 * audit flag: such a surface is for getting at an item, not for judging it.
 */
export default function ItemContent({ entry }: { entry: EntryMeta }) {
  const { relativeTime } = useDates()
  const Content = kindOf(entry.type).ListRow

  return (
    <>
      <Content entry={entry} />
      {entry.favorite && (
        <span className="flex-none text-accent">
          <StarGlyph size={12} filled />
        </span>
      )}
      <span className={`flex-none ${META}`}>{relativeTime(stampOf(entry))}</span>
    </>
  )
}
