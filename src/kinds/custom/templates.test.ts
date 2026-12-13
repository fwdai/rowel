import { describe, it, expect } from 'vitest'
import { FIELD_TYPES } from '@/components/elements/fields/CustomFields/types'
import importRs from '../../../src-tauri/crates/core/src/import/mod.rs?raw'
import { fieldsOf, laidOut, templateName, templateOf, TEMPLATE_IDS, TEMPLATES } from './templates'

// The templates an import fills, as the core lists them (`Template` in
// import/mod.rs): each one's id, and its fields' key, type and English label.
const importedTemplates = () =>
  [...importRs.matchAll(/const \w+: Template = Template \{\s*id: "(\w+)",\s*fields: &\[([\s\S]*?)\],\s*\};/g)].map(
    ([, id, body]) => ({
      id,
      fields: [...body.matchAll(/\("(\w+)", FIELD_(\w+), "([^"]+)"\)/g)].map(
        ([, key, type, label]) => ({ key, type: type.toLowerCase(), label })
      )
    })
  )

describe('TEMPLATES', () => {
  it('describes every template it declares, each key once', () => {
    expect(Object.keys(TEMPLATES)).toEqual([...TEMPLATE_IDS])
    for (const id of TEMPLATE_IDS) {
      const { fields } = TEMPLATES[id]
      expect(TEMPLATES[id].id).toBe(id)
      expect(new Set(fields.map(field => field.key)).size).toBe(fields.length)
      for (const field of fields) expect(FIELD_TYPES).toContain(field.type)
    }
  })

  // A template is written twice: here, where an item is laid out from it,
  // and in the core, where an import fills it. An imported item is found by
  // the same keys and typed the same way as one made by hand, so the two
  // lists have to agree, field for field and in order.
  it('lays out the templates an import fills exactly as the core fills them', () => {
    const imported = importedTemplates()
    expect(imported.map(template => template.id)).toEqual([
      'bank_account',
      'software_license',
      'crypto_wallet',
      'membership'
    ])
    for (const { id, fields } of imported) {
      const template = templateOf(id)
      expect(template?.fields.map(({ key, type, label }) => ({ key, type, label }))).toEqual(fields)
    }
  })

  // What a later change fills web forms from: the keys, whatever the labels say.
  it('keys an address the way a form is filled from it', () => {
    expect(TEMPLATES.address.fields.map(field => field.key)).toEqual([
      'given_name',
      'family_name',
      'company',
      'street',
      'street2',
      'city',
      'region',
      'postal_code',
      'country',
      'phone',
      'email'
    ])
  })

  it('names the template a vault hands over, and no other', () => {
    expect(templateOf('wifi')).toBe(TEMPLATES.wifi)
    for (const id of ['vehicle', '__proto__', 'toString', '', undefined, 7])
      expect(templateOf(id)).toBeUndefined()
    expect(templateName('bank_account')).toBe('Bank account')
    expect(templateName('vehicle')).toBe('')
  })
})

describe('fieldsOf', () => {
  // Each type in the one form the core reads it in, empty, keyed and labelled.
  it('lays a template out as empty, typed, keyed fields', () => {
    expect(fieldsOf(TEMPLATES.wifi)).toEqual([
      { key: 'ssid', label: 'Network name', value: '' },
      { key: 'password', label: 'Password', value: '', secret: true },
      { key: 'security', label: 'Security', value: '' }
    ])
    expect(fieldsOf(TEMPLATES.software_license)).toContainEqual({
      key: 'purchase_date',
      label: 'Purchase date',
      value: '',
      type: 'date'
    })
  })
})

describe('laidOut', () => {
  it('gives a new draft its template’s fields', () => {
    const draft = laidOut({ type: 'custom', title: '', template: 'server' })
    expect(draft.extra?.map(field => field.key)).toEqual(['host', 'username', 'password', 'admin_url'])
  })

  // Chosen again over a draft from another template: what was typed stays,
  // the other template's empty rows go, and the new one's come in.
  it('keeps what was typed when another template is chosen', () => {
    const bank = laidOut({ type: 'custom', title: '', template: 'bank_account' })
    const typed = bank.extra!.map(field =>
      field.key === 'bank_name' ? { ...field, value: 'Lloyds' } : field
    )
    const wifi = laidOut({ ...bank, extra: [...typed, { label: 'Mine', value: '' }], template: 'wifi' })

    expect(wifi.extra?.map(field => field.key ?? field.label)).toEqual([
      'bank_name',
      'Mine',
      'ssid',
      'password',
      'security'
    ])
  })

  it('takes no template for an empty answer, and none of its empty rows', () => {
    const wifi = laidOut({ type: 'custom', title: '', template: 'wifi' })
    const blank = laidOut({ ...wifi, template: '' })
    expect('template' in blank).toBe(false)
    expect(blank.extra).toEqual([])
  })
})
