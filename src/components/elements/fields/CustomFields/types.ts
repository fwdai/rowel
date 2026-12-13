import type { ExtraField } from '@/api/types'
import type { TKey } from '@/i18n'
import { isSecret } from './extras'
import {
  AtGlyph,
  CalendarFieldGlyph,
  EyeOffGlyph,
  LinkFieldGlyph,
  MultilineGlyph,
  PhoneFieldGlyph,
  TextGlyph
} from '../../../Main/icons'

/**
 * What a custom field holds. Stored as the core stores it (`ExtraField` in
 * models.rs): text is no `type`, a secret is the `secret` flag with no `type`,
 * and the rest are `type`. A field that carries the flag beside a `type` — an
 * older build's conceal button left the type where it was — is a secret
 * (`isSecret`). A field a newer build typed with a name this list does not
 * have keeps it, and is drawn as text.
 */
export const FIELD_TYPES = ['text', 'secret', 'multiline', 'date', 'url', 'email', 'phone'] as const

export type FieldType = (typeof FIELD_TYPES)[number]

export const FIELD_TYPE_LABELS: Record<FieldType, TKey> = {
  text: 'Text',
  secret: 'Secret',
  multiline: 'Multiline',
  date: 'Date',
  url: 'URL',
  email: 'Email',
  phone: 'Phone'
}

export const FIELD_TYPE_GLYPHS: Record<FieldType, typeof TextGlyph> = {
  text: TextGlyph,
  secret: EyeOffGlyph,
  multiline: MultilineGlyph,
  date: CalendarFieldGlyph,
  url: LinkFieldGlyph,
  email: AtGlyph,
  phone: PhoneFieldGlyph
}

const isFieldType = (value: string): value is FieldType =>
  (FIELD_TYPES as readonly string[]).includes(value)

/** The field's type: a secret when it is concealed, else `type`, else text. */
export const typeOf = (field: ExtraField): string =>
  isSecret(field) ? 'secret' : field.type || 'text'

/** The type the row draws the field as: one this build knows, else text. */
export const shownType = (field: ExtraField): FieldType => {
  const type = typeOf(field)
  return isFieldType(type) ? type : 'text'
}

/** The field retyped, in the one form the type is stored in. The value stays. */
export const withType = (field: ExtraField, type: FieldType): ExtraField => {
  const rest = { ...field }
  delete rest.type
  delete rest.secret
  if (type === 'secret') return { ...rest, secret: true }
  if (type === 'text') return rest
  return { ...rest, type }
}
