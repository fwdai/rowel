import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import { editEntry, setView, useUi, usePrefs, useVault } from '@/store'
import type { EntryMeta } from '@/api/types'
import { deferred, withEntries, loginEntry, loginMeta } from './utils'
import { mockCommand } from './ipc'

const open = () => userEvent.keyboard('{Meta>}k{/Meta}')

const seed = () =>
  withEntries([
    loginMeta({ id: 'l1', title: 'Google', urlHost: 'google.com' }),
    loginMeta({ id: 'l2', title: 'Airbnb', urlHost: 'airbnb.com' }),
    { id: 'c1', type: 'card', title: 'Visa', tags: [], urlHost: '', favorite: false }
  ])

beforeEach(() => vi.clearAllMocks())

describe('command palette', () => {
  it('opens on ⌘K and closes on Escape', async () => {
    seed()
    render(<Main />)
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()

    await open()
    expect(screen.getByTestId('command-palette')).toBeInTheDocument()

    await userEvent.keyboard('{Escape}')
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()
  })

  it('lists every command before anything is typed', async () => {
    seed()
    render(<Main />)
    await open()

    const palette = within(screen.getByTestId('command-palette'))
    expect(palette.getByText('Lock vault')).toBeInTheDocument()
    expect(palette.getByText('Settings')).toBeInTheDocument()
  })

  it('lists no items before anything is typed', async () => {
    seed()
    render(<Main />)
    await open()

    const palette = within(screen.getByTestId('command-palette'))
    expect(palette.queryByRole('group', { name: 'Items' })).not.toBeInTheDocument()
    expect(palette.queryAllByTestId('palette-entry')).toHaveLength(0)
  })

  it('lists the items a query matches below the commands', async () => {
    seed()
    render(<Main />)
    await open()
    await userEvent.keyboard('google')

    const palette = within(screen.getByTestId('command-palette'))
    const items = within(palette.getByRole('group', { name: 'Items' }))
    expect(items.getByText('Google')).toBeInTheDocument()
    expect(items.queryByText('Airbnb')).not.toBeInTheDocument()
  })

  // One run of rows for the arrows: the commands a query matches, then the
  // items it matches, in that order on screen and under the keys.
  it('runs the arrows from the last command into the first item', async () => {
    withEntries([
      loginMeta({ id: 'l1', title: 'Lock codes' }),
      loginMeta({ id: 'l2', title: 'Airbnb' })
    ])
    render(<Main />)
    await open()
    await userEvent.keyboard('lock')

    const palette = screen.getByTestId('command-palette')
    const rows = [...palette.querySelectorAll('[data-testid^="palette-"][role="option"]')]
    const commands = within(palette).getAllByTestId('palette-item')
    const items = within(palette).getAllByTestId('palette-entry')
    expect(commands.map(row => row.textContent)).toEqual(
      expect.arrayContaining([expect.stringContaining('Lock vault')])
    )
    expect(items).toHaveLength(1)
    expect(items[0]).toHaveTextContent('Lock codes')
    expect(rows).toEqual([...commands, ...items])

    await userEvent.keyboard('{ArrowDown}'.repeat(commands.length - 1))
    expect(commands[commands.length - 1]).toHaveAttribute('aria-selected', 'true')
    await userEvent.keyboard('{ArrowDown}')
    expect(items[0]).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByTestId('command-palette-input')).toHaveAttribute(
      'aria-activedescendant',
      items[0].id
    )

    await userEvent.keyboard('{Enter}')
    expect(useVault.getState().currentId).toBe('l1')
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()
  })

  it('lists no more than eight items: the list column shows every match', async () => {
    withEntries(
      Array.from({ length: 12 }, (_, n) => loginMeta({ id: `m${n}`, title: `Mail ${n}` }))
    )
    render(<Main />)
    await open()
    await userEvent.keyboard('mail')

    expect(screen.getAllByTestId('palette-entry')).toHaveLength(8)
  })

  it('opens the focused item in All Items on ⏎', async () => {
    seed()
    render(<Main />)
    act(() => setView('favorites'))
    await open()
    await userEvent.keyboard('airbnb{Enter}')

    expect(useVault.getState().currentId).toBe('l2')
    expect(useUi.getState().view).toBe('items')
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()
  })

  // An editor holding unsaved changes is not jumped away from: the item stays
  // unopened, the draft stays, and a notice says what to do.
  it('keeps an unsaved draft rather than opening an item over it', async () => {
    seed()
    mockCommand('reveal_entry', ({ id }) => loginEntry({ id: id as string }))
    render(<Main />)
    await userEvent.click(screen.getAllByTestId('entry-item')[0])
    const editing = useVault.getState().currentId
    act(() => editEntry())
    const title = await waitFor(() => {
      const box = document.querySelector<HTMLInputElement>('input[name="title"]')
      expect(box).not.toBeNull()
      return box!
    })
    await userEvent.type(title, ' edited')

    await open()
    await userEvent.keyboard('visa{Enter}')

    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()
    expect(useVault.getState().currentId).toBe(editing)
    expect(useVault.getState().editing).toBe(true)
    expect(title.value).toContain(' edited')
    expect(await screen.findByTestId('notice-toast')).toHaveTextContent(
      'Save or discard your changes before opening another item.'
    )
  })

  // Save is there to press with nothing typed, and its answer selects the row
  // it wrote: a jump made while it is out would be undone when it lands, so
  // it is refused until then.
  it('does not open an item while a save is still out', async () => {
    seed()
    mockCommand('reveal_entry', ({ id }) => loginEntry({ id: id as string }))
    const answer = deferred<EntryMeta>()
    mockCommand('save_entry', () => answer.promise)
    render(<Main />)
    await userEvent.click(screen.getAllByTestId('entry-item')[0])
    const saved = useVault.getState().currentId!
    act(() => editEntry())
    await waitFor(() => expect(document.querySelector('input[name="title"]')).not.toBeNull())
    await userEvent.click(screen.getByText('Save'))

    await open()
    await userEvent.keyboard('visa{Enter}')
    expect(useVault.getState().currentId).toBe(saved)
    expect(await screen.findByTestId('notice-toast')).toBeInTheDocument()

    await act(async () => answer.resolve(loginMeta({ id: saved })))
    expect(useVault.getState().currentId).toBe(saved)

    await open()
    await userEvent.keyboard('visa{Enter}')
    expect(useVault.getState().currentId).toBe('c1')
  })

  // The same editor with nothing typed is left like any other open item.
  it('opens an item over an editor with nothing unsaved', async () => {
    seed()
    mockCommand('reveal_entry', ({ id }) => loginEntry({ id: id as string }))
    render(<Main />)
    await userEvent.click(screen.getAllByTestId('entry-item')[0])
    act(() => editEntry())
    await waitFor(() =>
      expect(document.querySelector('input[name="title"]')).not.toBeNull()
    )

    await open()
    await userEvent.keyboard('visa{Enter}')

    expect(useVault.getState().currentId).toBe('c1')
    expect(useVault.getState().editing).toBe(false)
  })

  it('ranks the matching commands, best first', async () => {
    seed()
    render(<Main />)
    await open()
    await userEvent.keyboard('lock')

    // Both start with it; the shorter, closer match leads.
    const rows = screen.getAllByTestId('palette-item')
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveTextContent('Lock vault')
    expect(rows[1]).toHaveTextContent('Lockbox health')
  })

  it('runs the focused command on ⏎', async () => {
    seed()
    render(<Main />)
    await open()
    await userEvent.keyboard('settings{Enter}')

    expect(useUi.getState().settings).toBe(true)
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()
  })

  it('moves focus with the arrow keys and runs the focused command', async () => {
    seed()
    render(<Main />)
    await open()
    // Commands: new login · new credit card · new secure note · new identity ·
    // new SSH key · new API key · new env file · new custom item · add a
    // secret · generate a password · lock vault · toggle theme · lockbox
    // health · settings — thirteen moves down from the first.
    await userEvent.keyboard(
      '{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{Enter}'
    )

    expect(useUi.getState().settings).toBe(true)
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()
  })

  // Focus never leaves the field, so the row the arrows land on is only
  // announced through aria-activedescendant.
  it('points the field at the focused row for a screen reader', async () => {
    seed()
    render(<Main />)
    await open()

    const palette = within(screen.getByTestId('command-palette'))
    const field = screen.getByTestId('command-palette-input')
    const rows = screen.getAllByTestId('palette-item')
    expect(field).toHaveAttribute('aria-controls', palette.getByRole('listbox').id)
    expect(field).toHaveAttribute('aria-activedescendant', rows[0].id)

    await userEvent.keyboard('{ArrowDown}')

    expect(field).toHaveAttribute('aria-activedescendant', rows[1].id)
    expect(rows[1].id).not.toBe('')
  })

  it('opens the Health report', async () => {
    seed()
    render(<Main />)
    await open()
    await userEvent.keyboard('health{Enter}')

    expect(useUi.getState().view).toBe('health')
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument()
  })

  it('runs a command on click', async () => {
    seed()
    render(<Main />)
    const before = usePrefs.getState().theme

    await open()
    await userEvent.click(screen.getByText('Toggle theme'))

    expect(usePrefs.getState().theme).not.toBe(before)
  })
})
