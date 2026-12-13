import { CustomGlyph } from '@/components/Main/icons'
import type { Kind } from '../types'
import { defaults, eyebrow, isValid, listSubtitle, primarySecret } from './meta'
import { laidOut, TEMPLATE_IDS, TEMPLATES } from './templates'
import ListRow from './ListRow'
import Fields from './Fields'

const custom: Kind = {
  type: 'custom',
  label: 'Custom item',
  pluralLabel: 'Custom items',
  description: 'Bank accounts, Wi-Fi, licenses & more',
  addLabel: 'Add a custom item',
  untitledLabel: 'Untitled item',
  emptyLabel: 'No custom items yet',
  noMatchesLabel: 'No matches for “{{query}}” in custom items',
  Glyph: CustomGlyph,
  tint: 'custom',
  defaults,
  isValid,
  primarySecret,
  primaryActionLabel: 'Copy secret',
  listSubtitle,
  eyebrow,
  // The templates, and last the item made from none: its answer is no
  // template at all, which the draft does not keep.
  choices: {
    field: 'template',
    title: 'Which template?',
    options: [
      ...TEMPLATE_IDS.map(id => ({
        value: id,
        label: TEMPLATES[id].name,
        Glyph: TEMPLATES[id].Glyph,
        tint: TEMPLATES[id].tint
      })),
      { value: '', label: 'Blank item', Glyph: CustomGlyph }
    ]
  },
  seeded: laidOut,
  ListRow,
  Fields
}

export default custom
