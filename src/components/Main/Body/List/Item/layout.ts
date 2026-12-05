import { createContext } from 'react'

/**
 * How a row sets out its two lines. `list` is every item view's: the flag
 * beside the title and `sub` under it. `issues` is the Health list's: `sub`
 * after the title, where it gives way first, and the flags on a line of their
 * own, since they are what that list is about.
 *
 * A context rather than a prop, because the row is drawn by each kind's own
 * `ListRow` (src/kinds), which hands `Row` its tile and lines and has no say
 * in where they go.
 */
export type RowLayout = 'list' | 'issues'

export const RowLayoutContext = createContext<RowLayout>('list')
