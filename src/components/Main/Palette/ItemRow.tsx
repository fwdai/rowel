import type { EntryMeta } from '@/api/types'
import ItemContent from '@/components/elements/ItemContent'
import Row from './Row'

interface Props {
  id: string
  entry: EntryMeta
  focused: boolean
  onOpen: () => void
  onHover: () => void
}

// One item among the palette's results, drawn as the main list draws it
// inside the palette's row shell.
export default function ItemRow({ id, entry, focused, onOpen, onHover }: Props) {
  return (
    <Row
      id={id}
      focused={focused}
      onClick={onOpen}
      onHover={onHover}
      className="rounded-md px-2.5 py-2"
      testid="palette-entry"
    >
      <ItemContent entry={entry} />
    </Row>
  )
}
