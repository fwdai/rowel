import { FileGlyph } from '@/components/Main/icons'
import type { KindLook } from '../types'
import ListRow from './ListRow'

/**
 * An item of a kind this build does not know — one a newer build wrote
 * (`custom`, or whatever comes after it) — as far as this build can draw it:
 * its title, under a neutral name and glyph. It has no fields, no secret and
 * no editor, so it opens to a pane that asks for an update, and nothing
 * reveals, copies, edits or shares it.
 */
const unknown: KindLook = {
  label: 'Item',
  pluralLabel: 'Other items',
  untitledLabel: 'Untitled',
  Glyph: FileGlyph,
  ListRow
}

export default unknown
