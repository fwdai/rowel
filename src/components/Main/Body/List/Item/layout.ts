import { createContext } from 'react'

/**
 * How a row sets out its two lines. `list` is every item view's: `sub` under
 * the title, and beside it one quiet mark when the audit flagged the password
 * (`Mark`). `issues` is the Health list's: `sub` after the title, where it
 * gives way first, and every issue spelled out as a flag on a line of its own,
 * since they are what that list is about.
 *
 * A context rather than a prop, because the row is drawn by each kind's own
 * `ListRow` (src/kinds), which hands `Row` its tile and lines and has no say
 * in where they go.
 */
export type RowLayout = 'list' | 'issues'

export const RowLayoutContext = createContext<RowLayout>('list')

/**
 * A row's box, wherever an item is listed — the list's own rows and the rows
 * search finds in other lockboxes. Its left edge is the selection's mark, so
 * the caller gives it a colour: the accent when selected, none otherwise.
 */
export const ROW_BOX = [
  // A finger needs a 44pt row where a mouse is happy with 30. This is a
  // capability rule, not a shell one: it holds wherever *any* pointer is
  // coarse — a touch laptop has a fine one too — and costs no render branch.
  'flex cursor-pointer items-center gap-3 border-l-2 py-2.5 pl-[14px] pr-4 any-pointer-coarse:py-3.5',
  // The rule under the row: full-width in the desktop's list pane, and on the
  // phone a rule from the text column to the edge, the way iOS separates rows
  // — 16px gutter + 40px tile + the 14px gap it takes.
  'inset-shadow-hairline max-md:gap-3.5 max-md:inset-shadow-none max-md:hairline-inset-[70px]'
].join(' ')
