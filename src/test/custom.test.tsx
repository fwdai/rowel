import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import Show from '@/components/Main/Body/Aside/Show'
import type { Entry, EntryMeta, ExtraField } from '@/api/types'
import { setFilterQuery, setFilterType, startEntry, useVault } from '@/store'
import { fieldsOf, TEMPLATE_IDS, TEMPLATES } from '@/kinds/custom/templates'
import { loginMeta, withEntries } from './utils'
import { calls, mockCommand } from './ipc'
import { setLayout } from './layout'
import { toEntryMeta } from './meta'

const customMeta = (overrides: Partial<EntryMeta> = {}): EntryMeta =>
  loginMeta({ id: 'c1', type: 'custom', title: 'Home', urlHost: '', template: 'wifi', ...overrides })

const WIFI: ExtraField[] = [
  { key: 'ssid', label: 'Network name', value: 'Home;Net' },
  { key: 'password', label: 'Password', value: 'hunter22', secret: true },
  { key: 'security', label: 'Security', value: 'WPA2' }
]

const customEntry = (overrides: Partial<Entry> = {}): Entry =>
  ({
    id: 'c1',
    type: 'custom',
    title: 'Home',
    template: 'wifi',
    extra: WIFI,
    note: 'Router in the hall',
    tags: [],
    ...overrides
  }) as Entry

const rows = () => screen.queryAllByTestId('entry-item')
const titles = () => rows().map(row => within(row).getByTestId('entry-item-title').textContent)
const open = (title: string) =>
  userEvent.click(rows().find(row => row.textContent?.includes(title))!)
const savedEntry = () => calls('save_entry')[0].entry as Entry

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('save_entry', ({ entry }) => toEntryMeta(entry as Entry))
  mockCommand('reveal_entry', () => customEntry())
})

describe('adding a custom item', () => {
  it('asks which template on the picker’s second page, blank last', async () => {
    withEntries([loginMeta()])
    render(<Main />)
    await userEvent.click(screen.getByTestId('add-entry-button'))
    await userEvent.click(screen.getByTestId('add-kind-custom'))

    const dialog = screen.getByTestId('add-secret-modal')
    expect(dialog).toHaveAccessibleName('Which template?')
    const choices = within(dialog).getAllByTestId(/^add-choice-/)
    expect(choices.map(choice => choice.textContent)).toEqual([
      'Bank account1',
      'Wi-Fi network2',
      'Software license3',
      'Crypto wallet4',
      'Membership5',
      'Server6',
      'Database7',
      'Address8',
      'Blank item9'
    ])
  })

  it('opens the form laid out with the template’s fields', async () => {
    withEntries([loginMeta()])
    render(<Main />)
    await userEvent.click(screen.getByTestId('add-entry-button'))
    await userEvent.click(screen.getByTestId('add-kind-custom'))
    await userEvent.click(screen.getByTestId('add-choice-wifi'))

    expect(useVault.getState().creating).toBe('custom')
    const labels = Array.from(
      document.querySelectorAll<HTMLInputElement>('input[name^="extra-label-"]')
    ).map(box => box.value)
    expect(labels).toEqual(['Network name', 'Password', 'Security'])
    expect(screen.getByTestId('type-extra-1')).toHaveAttribute('title', 'Field type: Secret')
  })

  // Every template saves as an ordinary custom item: its id, and each of its
  // fields keyed and typed, left empty until typed into.
  it.each(TEMPLATE_IDS)('saves a new %s with the template’s keyed fields', async id => {
    act(() => startEntry('custom', { template: id }))
    render(<Show type="custom" editing />)

    await userEvent.type(document.querySelector('input[name="title"]')!, 'Mine')
    await userEvent.click(screen.getByText('Save'))

    const saved = savedEntry() as Entry & { template?: string }
    expect(saved.type).toBe('custom')
    expect(saved.template).toBe(id)
    expect(saved.extra).toEqual(fieldsOf(TEMPLATES[id]))
  })

  it('saves a blank item without a template', async () => {
    act(() => startEntry('custom', { template: '' }))
    render(<Show type="custom" editing />)

    await userEvent.type(document.querySelector('input[name="title"]')!, 'Locker')
    await userEvent.click(screen.getByTestId('add-extra-field'))
    await userEvent.type(document.querySelector('input[name="extra-label-0"]')!, 'Code')
    await userEvent.type(document.querySelector('input[name="extra-value-0"]')!, '1234')
    await userEvent.click(screen.getByText('Save'))

    const saved = savedEntry() as Entry & { template?: string }
    expect('template' in saved).toBe(false)
    expect(saved.extra).toEqual([{ label: 'Code', value: '1234' }])
  })

  // An item made from a template is the user's to reshape.
  it('lets a template’s field be renamed, retyped and removed', async () => {
    act(() => startEntry('custom', { template: 'wifi' }))
    render(<Show type="custom" editing />)

    await userEvent.type(document.querySelector('input[name="title"]')!, 'Office')
    const label = document.querySelector<HTMLInputElement>('input[name="extra-label-2"]')!
    await userEvent.clear(label)
    await userEvent.type(label, 'Band')
    await userEvent.click(screen.getByTestId('type-extra-2'))
    await userEvent.click(screen.getByTestId('type-extra-2-multiline'))
    await userEvent.click(screen.getByTestId('remove-extra-0'))
    await userEvent.click(screen.getByText('Save'))

    expect(savedEntry().extra).toEqual([
      { key: 'password', label: 'Password', value: '', secret: true },
      { key: 'security', label: 'Band', value: '', type: 'multiline' }
    ])
  })
})

describe('a custom item in the list', () => {
  const ROWS = [
    loginMeta(),
    customMeta({ tags: ['home'] }),
    customMeta({ id: 'c2', title: 'Lloyds', template: 'bank_account' }),
    customMeta({ id: 'c3', title: 'Locker', template: undefined })
  ]

  it('is listed under its kind, the template’s name its subtitle', () => {
    withEntries(ROWS)
    render(<Main />)

    expect(screen.getByText('Custom items')).toBeInTheDocument()
    const home = rows().find(row => row.textContent?.includes('Home'))!
    expect(home).toHaveTextContent('Wi-Fi network · home')
    const bank = rows().find(row => row.textContent?.includes('Lloyds'))!
    expect(bank).toHaveTextContent('Bank account')
    // Its section opens its filter, as a known kind's does.
    expect(screen.getByTestId('group-custom').tagName).toBe('BUTTON')
  })

  it('is counted, filtered and found by its template’s name', () => {
    withEntries(ROWS)
    render(<Main />)

    fireEvent.click(screen.getByTestId('list-title'))
    expect(screen.getByTestId('scope-option-custom-count')).toHaveTextContent('3')
    fireEvent.click(screen.getByTestId('list-title'))

    act(() => setFilterType('custom'))
    expect(titles()).toEqual(['Home', 'Lloyds', 'Locker'])

    act(() => setFilterType(null))
    act(() => setFilterQuery('bank account'))
    expect(titles()).toEqual(['Lloyds'])
  })
})

describe('reading a custom item', () => {
  it('shows its fields and note, the template named in the eyebrow', async () => {
    withEntries([customMeta()])
    render(<Main />)
    await open('Home')

    expect(await screen.findByTestId('entry-eyebrow-template')).toHaveTextContent('Wi-Fi network')
    expect(screen.getByTestId('entry-extra-value-0')).toHaveTextContent('Home;Net')
    expect(screen.getByTestId('entry-extra-value-1')).not.toHaveTextContent('hunter22')
    expect(screen.getByTestId('entry-value-note')).toHaveTextContent('Router in the hall')
    // Its first secret is the header's copy.
    await userEvent.click(screen.getByTestId('primary-action-button'))
    expect(calls('copy_to_clipboard')).toContainEqual(
      expect.objectContaining({ value: 'hunter22' })
    )
  })

  // A newer build's template is an item made from none here: opened, not
  // refused.
  it('opens one made from a template this build does not know as a plain custom item', async () => {
    mockCommand('reveal_entry', () =>
      customEntry({
        template: 'vehicle',
        extra: [{ key: 'plate', label: 'Plate', value: 'AB12 CDE' }]
      } as Partial<Entry>)
    )
    withEntries([customMeta({ title: 'Car', template: 'vehicle' })])
    render(<Main />)
    await open('Car')

    expect(await screen.findByTestId('entry-extra-value-0')).toHaveTextContent('AB12 CDE')
    expect(screen.queryByTestId('entry-update-to-open')).not.toBeInTheDocument()
    expect(screen.queryByTestId('entry-eyebrow-template')).not.toBeInTheDocument()
    expect(rows()[0]).not.toHaveTextContent('vehicle')

    await userEvent.click(screen.getByTestId('more-actions-button'))
    expect(screen.getByTestId('edit-entry-button')).toBeInTheDocument()
    expect(screen.getByTestId('share-entry-button')).toBeInTheDocument()
  })
})

describe('a Wi-Fi network’s join code', () => {
  it('is drawn only once asked for, in a dialog, and gone once closed', async () => {
    withEntries([customMeta()])
    render(<Main />)
    await open('Home')

    await screen.findByTestId('entry-extra-value-0')
    expect(screen.queryByTestId('wifi-code')).not.toBeInTheDocument()
    await userEvent.click(screen.getByTestId('wifi-code-button'))

    const dialog = screen.getByTestId('wifi-code-modal')
    expect(dialog).toHaveAccessibleName('Join “Home;Net”')
    expect(within(dialog).getByTestId('wifi-code').querySelector('svg')).not.toBeNull()

    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByTestId('wifi-code-modal')).not.toBeInTheDocument())
  })

  it('is offered on a Wi-Fi network alone, and not while editing', async () => {
    mockCommand('reveal_entry', () =>
      customEntry({ template: 'bank_account', extra: WIFI } as Partial<Entry>)
    )
    withEntries([customMeta({ template: 'bank_account' })])
    render(<Main />)
    await open('Home')

    await screen.findByTestId('entry-extra-value-0')
    expect(screen.queryByTestId('wifi-code-button')).not.toBeInTheDocument()
  })
})

describe('a custom item on the phone', () => {
  it('opens to its fields, and is added from the same template page', async () => {
    setLayout('compact')
    withEntries([customMeta()])
    render(<Main />)
    await open('Home')

    expect(await screen.findByTestId('entry-screen')).toBeInTheDocument()
    expect(await screen.findByTestId('entry-extra-value-0')).toHaveTextContent('Home;Net')
    expect(screen.getByTestId('wifi-code-button')).toBeInTheDocument()
  })

  it('is added from the picker’s template page', async () => {
    setLayout('compact')
    withEntries([loginMeta()])
    render(<Main />)
    await userEvent.click(screen.getByTestId('add-entry-button'))
    await userEvent.click(screen.getByTestId('add-kind-custom'))
    await userEvent.click(screen.getByTestId('add-choice-address'))

    expect(useVault.getState().creating).toBe('custom')
    await waitFor(() =>
      expect(document.querySelector<HTMLInputElement>('input[name="extra-label-0"]')?.value).toBe(
        'Given name'
      )
    )
  })
})
