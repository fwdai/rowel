import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import type { EntryMeta } from '@/api/types'
import { editEntry, pickAll, setFilterQuery, setFilterType, setView, useVault } from '@/store'
import { copyValue } from '@/services/entries'
import { loginEntry, loginMeta, withEntries } from './utils'
import { calls, mockCommand } from './ipc'
import { setLayout } from './layout'

// A custom item, which this build's core stores and its webview has no view
// for, and a kind some later build might write: to the webview both are a kind
// it does not know.
const custom = loginMeta({
  id: 'c1',
  type: 'custom',
  title: 'Home Wi-Fi',
  urlHost: '',
  template: 'wifi'
})
const future = loginMeta({ id: 'f1', type: 'future_kind', title: 'Something newer', urlHost: '' })
const ROWS: EntryMeta[] = [loginMeta(), custom, future]

const rows = () => screen.queryAllByTestId('entry-item')
const titles = () => rows().map(row => within(row).getByTestId('entry-item-title').textContent)
const open = (title: string) =>
  userEvent.click(rows().find(row => row.textContent?.includes(title))!)
// A kind's figure, as the list title's menu gives it.
const count = (value: string) => {
  fireEvent.click(screen.getByTestId('list-title'))
  const figure = screen.getByTestId(`scope-option-${value}-count`).textContent
  fireEvent.click(screen.getByTestId('list-title'))
  return figure
}

// What only a kind this build knows offers: edit, share, the copy action.
const expectReadOnly = async () => {
  expect(await screen.findByTestId('entry-update-to-open')).toHaveTextContent(
    'Update Rowel to open this item'
  )
  expect(screen.queryByTestId('primary-action-button')).not.toBeInTheDocument()
  await userEvent.click(screen.getByTestId('more-actions-button'))
  expect(screen.queryByTestId('edit-entry-button')).not.toBeInTheDocument()
  expect(screen.queryByTestId('share-entry-button')).not.toBeInTheDocument()
  expect(screen.getByTestId('delete-entry-button')).toBeInTheDocument()
  expect(calls('reveal_entry')).toEqual([])
}

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('reveal_entry', ({ id }) => loginEntry({ id: id as string }))
})

describe('an item of a kind this build does not know', () => {
  it('is listed by its title, in one section after the kinds it knows', () => {
    withEntries(ROWS)
    render(<Main />)

    expect(titles()).toEqual(['Google', 'Home Wi-Fi', 'Something newer'])
    expect(screen.getByText('Other items')).toBeInTheDocument()
    // A known kind's caption opens its filter; there is none for these.
    expect(screen.getByTestId('group-login').tagName).toBe('BUTTON')
    expect(screen.getByTestId('group-custom').tagName).toBe('DIV')
  })

  it('counts in All Items, is found by its title, and falls under no kind', () => {
    withEntries(ROWS)
    render(<Main />)

    expect(count('all')).toBe('3')
    expect(count('login')).toBe('1')

    act(() => setFilterType('login'))
    expect(titles()).toEqual(['Google'])

    act(() => setFilterType(null))
    act(() => setFilterQuery('Wi-Fi'))
    expect(titles()).toEqual(['Home Wi-Fi'])
  })

  it('opens to a pane that asks for an update, and is never revealed', async () => {
    withEntries(ROWS)
    render(<Main />)
    await open('Home Wi-Fi')

    expect(screen.getByRole('heading', { name: 'Home Wi-Fi' })).toBeInTheDocument()
    await expectReadOnly()

    // ⌘E and the copy chords find nothing to act on either.
    act(() => editEntry())
    expect(useVault.getState().editing).toBe(false)
    await copyValue(custom, 'secret')
    expect(calls('reveal_entry')).toEqual([])
  })

  it('is starred and archived like any other item', async () => {
    withEntries(ROWS)
    render(<Main />)
    await open('Something newer')

    await userEvent.click(screen.getByTestId('favorite-toggle'))
    expect(calls('set_favorite')).toContainEqual({ id: 'f1', favorite: true })

    await userEvent.click(screen.getByTestId('more-actions-button'))
    await userEvent.click(screen.getByTestId('delete-entry-button'))
    await userEvent.click(screen.getByTestId('delete-entry-confirm'))
    expect(calls('delete_entry')).toContainEqual({ id: 'f1' })
  })

  it('is picked into a batch with the rest', () => {
    withEntries(ROWS)
    render(<Main />)
    act(() => pickAll(ROWS.map(row => row.id)))

    expect(screen.getByTestId('batch-summary')).toHaveTextContent('3 items selected')
  })

  it('is listed in Health with its title, and opens to the same pane', async () => {
    withEntries(ROWS, { c1: { score: 1, isWeak: true, isRepeating: false, breached: false } })
    setView('health')
    render(<Main />)

    expect(titles()).toEqual(['Home Wi-Fi'])
    await open('Home Wi-Fi')
    // The issue is said; its fixes take the editor, which the item has none of.
    expect(await screen.findByTestId('entry-issues')).toBeInTheDocument()
    expect(screen.queryByTestId('entry-issue-generate')).not.toBeInTheDocument()
    await expectReadOnly()
  })

  it('opens to the same pane on the phone', async () => {
    setLayout('compact')
    withEntries(ROWS)
    render(<Main />)
    await open('Home Wi-Fi')

    expect(await screen.findByTestId('entry-screen')).toBeInTheDocument()
    await expectReadOnly()
  })
})
