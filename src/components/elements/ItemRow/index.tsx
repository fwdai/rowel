import type { EntryMeta } from '@/api/types'
import ResultRow from '../ResultRow'
import ItemContent from './Content'

interface Props {
  id: string
  entry: EntryMeta
  focused: boolean
  onClick: () => void
  onHover: () => void
  testid: string
}

// One item among a search surface's results (the ⌘K palette, the quick
// window), drawn as the main list draws it inside the shared result shell.
export default function ItemRow({ entry, ...row }: Props) {
  return (
    <ResultRow {...row} className="rounded-md px-2.5 py-2">
      <ItemContent entry={entry} />
    </ResultRow>
  )
}

export { ItemContent }
