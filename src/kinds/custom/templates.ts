import type { ExtraField } from '@/api/types'
import { t, type TKey } from '@/i18n'
import type { EntryDraft } from '@/kinds/draft'
import { rowsOf } from '@/components/elements/fields/CustomFields/extras'
import { withType, type FieldType } from '@/components/elements/fields/CustomFields/types'
import {
  AddressGlyph,
  BankGlyph,
  DatabaseGlyph,
  LicenseKeyGlyph,
  MembershipGlyph,
  ServerGlyph,
  WalletGlyph,
  WifiGlyph
} from '@/components/Main/icons'
import type { Glyph, Kind } from '../types'

/**
 * What a custom item can be made from. A template is only where an item
 * starts: its fields are laid out as ordinary custom fields, each with the
 * template's `key`, and from there the user renames, retypes, removes and adds
 * them like any other. The item keeps the template's id for its mark and its
 * name in the list; an id this list does not have (a newer build's) is an
 * item made from no template here.
 *
 * The keys are the stable names other code finds a field by, whatever the
 * user calls it: an address's are what a web form is filled from.
 */

export const TEMPLATE_IDS = [
  'bank_account',
  'wifi',
  'software_license',
  'crypto_wallet',
  'membership',
  'server',
  'database',
  'address'
] as const

export type TemplateId = (typeof TEMPLATE_IDS)[number]

export interface TemplateField {
  key: string
  /** Untranslated: written into the field in the user's language when laid out. */
  label: TKey
  type: FieldType
  /** A secret edited and read on several lines: a recovery phrase. */
  wrap?: true
}

export interface Template {
  id: TemplateId
  name: TKey
  Glyph: Glyph
  tint: Kind['tint']
  fields: TemplateField[]
}

const field = (key: string, label: TKey, type: FieldType = 'text'): TemplateField => ({
  key,
  label,
  type
})

export const TEMPLATES: Record<TemplateId, Template> = {
  bank_account: {
    id: 'bank_account',
    name: 'Bank account',
    Glyph: BankGlyph,
    tint: 'card',
    fields: [
      field('bank_name', 'Bank name'),
      field('account_holder', 'Account holder'),
      field('account_number', 'Account number', 'secret'),
      field('iban', 'IBAN'),
      field('swift', 'SWIFT/BIC'),
      field('routing_number', 'Routing number'),
      field('pin', 'PIN', 'secret'),
      field('phone', 'Phone', 'phone'),
      field('website', 'Website', 'url')
    ]
  },
  wifi: {
    id: 'wifi',
    name: 'Wi-Fi network',
    Glyph: WifiGlyph,
    tint: 'apikey',
    fields: [
      field('ssid', 'Network name'),
      field('password', 'Password', 'secret'),
      field('security', 'Security')
    ]
  },
  software_license: {
    id: 'software_license',
    name: 'Software license',
    Glyph: LicenseKeyGlyph,
    tint: 'ssh',
    fields: [
      field('product', 'Product'),
      field('license_key', 'License key', 'secret'),
      field('licensed_to', 'Licensed to'),
      field('email', 'Email', 'email'),
      field('purchase_date', 'Purchase date', 'date'),
      field('version', 'Version'),
      field('website', 'Website', 'url')
    ]
  },
  crypto_wallet: {
    id: 'crypto_wallet',
    name: 'Crypto wallet',
    Glyph: WalletGlyph,
    tint: 'note',
    fields: [
      field('wallet_name', 'Wallet name'),
      { ...field('recovery_phrase', 'Recovery phrase', 'secret'), wrap: true },
      field('address', 'Address'),
      field('pin', 'PIN or passphrase', 'secret')
    ]
  },
  membership: {
    id: 'membership',
    name: 'Membership',
    Glyph: MembershipGlyph,
    tint: 'identity',
    fields: [
      field('organization', 'Organization'),
      field('member_number', 'Member number'),
      field('member_name', 'Member name'),
      field('expiry_date', 'Expires', 'date'),
      field('phone', 'Phone', 'phone'),
      field('website', 'Website', 'url')
    ]
  },
  server: {
    id: 'server',
    name: 'Server',
    Glyph: ServerGlyph,
    tint: 'env',
    fields: [
      field('host', 'Host'),
      field('username', 'Username'),
      field('password', 'Password', 'secret'),
      field('admin_url', 'Admin console', 'url')
    ]
  },
  database: {
    id: 'database',
    name: 'Database',
    Glyph: DatabaseGlyph,
    tint: 'env',
    fields: [
      field('db_type', 'Type'),
      field('host', 'Host'),
      field('port', 'Port'),
      field('database', 'Database name'),
      field('username', 'Username'),
      field('password', 'Password', 'secret')
    ]
  },
  address: {
    id: 'address',
    name: 'Address',
    Glyph: AddressGlyph,
    tint: 'login',
    fields: [
      field('given_name', 'Given name'),
      field('family_name', 'Family name'),
      field('company', 'Company'),
      field('street', 'Street'),
      field('street2', 'Street line 2'),
      field('city', 'City'),
      field('region', 'State or region'),
      field('postal_code', 'Postal code'),
      field('country', 'Country'),
      field('phone', 'Phone', 'phone'),
      field('email', 'Email', 'email')
    ]
  }
}

/**
 * The template an item names, or none. What a vault hands over is free text,
 * so this asks the list rather than indexing it: a bare lookup would answer
 * `__proto__` with the object's own prototype.
 */
export const templateOf = (id: unknown): Template | undefined =>
  typeof id === 'string' && (TEMPLATE_IDS as readonly string[]).includes(id)
    ? TEMPLATES[id as TemplateId]
    : undefined

/** What the list calls an item's template, in the user's language; '' for none. */
export const templateName = (id: unknown): string => {
  const template = templateOf(id)
  return template ? t(template.name) : ''
}

/** A template's fields as an item holds them: empty, typed, keyed, labelled in the user's language. */
export const fieldsOf = (template: Template): ExtraField[] =>
  template.fields.map(spec => withType({ key: spec.key, label: t(spec.label), value: '' }, spec.type))

/** Whether the item's template edits and reads `field` on several lines. */
export const wraps = (template: Template | undefined, field: ExtraField): boolean =>
  !!template?.fields.some(spec => spec.key === field.key && spec.wrap)

/**
 * A new draft cut to the template it names: the template's fields laid out
 * after whatever the user has already typed. A template chosen again over a
 * draft made from another keeps every row that holds something and drops the
 * other's empty ones; no template drops them all. An empty id is no template,
 * and is not kept.
 */
export const laidOut = (draft: EntryDraft): EntryDraft => {
  const template = templateOf(draft.template)
  const kept = rowsOf(draft.extra).filter(row => !row.key || row.value.trim())
  const have = new Set(kept.map(row => row.key))
  const added = template ? fieldsOf(template).filter(row => !have.has(row.key)) : []
  const next: EntryDraft = { ...draft, extra: [...kept, ...added] }
  if (!draft.template) delete next.template
  return next
}
