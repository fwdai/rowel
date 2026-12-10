import { describe, it, expect } from 'vitest'
import { FIELD_TYPES } from '@/components/elements/fields/CustomFields/types'
import { fieldsOf, laidOut, templateName, templateOf, TEMPLATE_IDS, TEMPLATES } from './templates'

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
