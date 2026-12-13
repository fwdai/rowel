import type { Entry, EntryMeta } from '@/api/types'
import type { EntryDraft } from '@/kinds/draft'
import { filled } from '@/components/elements/fields/formats'
import { isSecret, rowsOf } from '@/components/elements/fields/CustomFields/extras'
import type { Kind } from '../types'
import { templateName, templateOf } from './templates'

export const defaults: EntryDraft = {
  type: 'custom',
  title: '',
  note: ''
}

// Every field is the user's to fill or leave; the title is what lists it.
export const isValid = (draft: EntryDraft): boolean => filled(draft.title)

/** The first secret the item holds — a Wi-Fi password, an account number. */
export const primarySecret = (entry: Entry): string =>
  rowsOf(entry.extra).find(field => isSecret(field) && field.value)?.value ?? ''

/** The template's name, then the tags: the row's metadata, never a field's value. */
export const listSubtitle = (entry: EntryMeta): string =>
  [templateName(entry.template), ...entry.tags].filter(Boolean).join(' · ')

export const eyebrow = (entry: EntryDraft) => {
  const name = templateName(entry.template)
  return name ? { text: name, testid: 'entry-eyebrow-template' } : null
}

/** The tile's tint: the template's own, the kind's for an item made from none. */
export const tintOf = (template?: string): Kind['tint'] => templateOf(template)?.tint ?? 'custom'
