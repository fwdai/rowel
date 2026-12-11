import { useMemo } from 'react'
import type { EntryMeta } from '@/api/types'
import { useVault } from '@/store'
import { searchIndex } from '@/services/entries'
import { itemSections } from '@/services/itemResults'
import { rank } from './search'
import { useCommands, type Command } from './commands'

// How many items trail the commands: the palette is a jump, not a list — the
// list column's search shows every match.
const ITEM_LIMIT = 8

export interface Results {
  commands: Command[]
  items: EntryMeta[]
}

// What `query` finds, in the order it is shown: the commands it matches, then
// the items, ranked as the quick window ranks them (`itemSections`). Items only
// once something is typed: an empty palette is a menu of commands.
//
// The commands are not memoized: scoring a dozen labels costs less than the
// dependency bookkeeping would, and `t` reads a module-level locale a
// dependency array cannot see. The item index is, since building it walks every
// row and the rows only change on a save or a sync.
export const useResults = (query: string): Results => {
  const entries = useVault(state => state.items)
  const index = useMemo(() => searchIndex(entries), [entries])
  const commands = rank(useCommands(), query, command => [{ text: command.label }])
  const items = itemSections(entries, query, { index, limit: ITEM_LIMIT })
    .filter(section => section.id === 'matches')
    .flatMap(section => section.entries)
  return { commands, items }
}
