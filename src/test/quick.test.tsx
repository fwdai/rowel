import { describe, it, expect, beforeEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Quick from '@/components/Quick'
import { useQuick } from '@/components/Quick/store'
import { useApp } from '@/store'
import { EVENTS } from '@/api/events'
import type { EntryMeta } from '@/api/types'
import { calls, mockCommand } from './ipc'
import { emitEvent } from './events'
import { loginEntry, loginMeta, seedApp } from './utils'

const locked = () => Promise.reject({ kind: 'locked', message: 'the vault is locked' })

const listing = (entries: EntryMeta[]) =>
  mockCommand('list_entries', () => ({ entries, session: 0 }))

const rows = [
  loginMeta({ id: 'g', title: 'GitHub', urlHost: 'github.com', updatedAt: '2024-03-01T00:00:00.000Z' }),
  loginMeta({ id: 'b', title: 'Bank', favorite: true }),
  { id: 'n', type: 'note', title: 'Wifi', tags: [], urlHost: '', favorite: false } as EntryMeta
]

const field = () => screen.getByTestId('quick-search-input')

beforeEach(() => {
  useQuick.setState({ entries: null, shown: 0, invited: false, fresh: false, unlocking: false })
})

// A device with biometric unlock set up, as the app holds it and as Rust
// answers when the window, put up, asks again.
const enrolled = () => {
  seedApp({ biometric: { available: true, canEnroll: true, type: 'touch', mode: null } })
  const status = useApp.getState().status
  mockCommand('app_status', () => status)
}

// The shortcut or the tray put the window up.
const putUp = () => act(() => emitEvent(EVENTS.quickShown, undefined))

describe('the quick window over a locked vault', () => {
  it('asks for biometrics the moment it is up, and searches once they open it', async () => {
    mockCommand('list_entries', locked)
    enrolled()
    mockCommand('unlock_biometric', () => ({ entries: rows, syncConfigured: false, session: 1 }))
    render(<Quick />)
    putUp()

    await waitFor(() => expect(calls('unlock_biometric')).toHaveLength(1))
    await waitFor(() => expect(field()).toBeInTheDocument(), { timeout: 3000 })
  })

  // The webview is loaded in a hidden window when the app starts, and stays
  // loaded behind a window that was put away: neither is a press of the
  // shortcut.
  it('asks for no biometrics unless the window was asked for', async () => {
    mockCommand('list_entries', locked)
    enrolled()
    mockCommand('unlock_biometric', () => new Promise(() => {}))
    render(<Quick />)
    await screen.findByTestId('quick-unlock')
    expect(calls('unlock_biometric')).toEqual([])

    putUp()
    await waitFor(() => expect(calls('unlock_biometric')).toHaveLength(1))

    // Put away, then the vault locks behind it: still no prompt.
    fireEvent.keyDown(window, { key: 'Escape' })
    act(() => useQuick.setState({ entries: rows, fresh: true }))
    act(() => emitEvent(EVENTS.vaultLocked, { epoch: 5 }))
    await screen.findByTestId('quick-unlock')
    expect(calls('unlock_biometric')).toHaveLength(1)
  })

  it('takes the master password where biometrics are not set up', async () => {
    mockCommand('list_entries', locked)
    mockCommand('unlock', () => ({ entries: rows, syncConfigured: false, session: 1 }))
    render(<Quick />)

    await userEvent.type(await screen.findByTestId('quick-unlock-input'), 'correct horse{Enter}')

    expect(calls('unlock_biometric')).toEqual([])
    expect(calls('unlock')).toEqual([{ password: 'correct horse' }])
    await waitFor(() => expect(field()).toBeInTheDocument(), { timeout: 3000 })
  })

  // A biometric prompt takes focus from the window while it is up.
  it('stays up while an unlock is out', async () => {
    mockCommand('list_entries', locked)
    mockCommand('unlock', () => new Promise(() => {}))
    render(<Quick />)
    await userEvent.type(await screen.findByTestId('quick-unlock-input'), 'pw{Enter}')

    fireEvent.blur(window)

    expect(calls('quick_hide')).toEqual([])
  })

  it('enters a session the main window opened', async () => {
    mockCommand('list_entries', locked)
    render(<Quick />)
    await screen.findByTestId('quick-unlock')

    act(() =>
      emitEvent(EVENTS.vaultUnlocked, {
        window: 'main',
        entries: rows,
        syncConfigured: false,
        session: 1
      })
    )

    expect(await screen.findByTestId('quick-search-input')).toBeInTheDocument()
  })

  // No rows yet is not a locked vault: until the read says so, nobody is
  // shown a master password field over a vault that may be open.
  it('shows no lock screen before the vault is known to be locked', async () => {
    let answer: (reason: unknown) => void = () => {}
    mockCommand('list_entries', () => new Promise((_, reject) => (answer = reject)))
    render(<Quick />)

    expect(screen.queryByTestId('quick-unlock')).not.toBeInTheDocument()
    expect(field()).toBeInTheDocument()

    await act(async () => answer({ kind: 'locked', message: 'the vault is locked' }))
    expect(await screen.findByTestId('quick-unlock')).toBeInTheDocument()
  })

  // A vault that locks under an open window was sealed on purpose: the lock
  // screen comes up with its card, and asks for nothing by itself until the
  // window is asked for again.
  it('asks for no biometrics when the vault locks under an open window', async () => {
    listing(rows)
    enrolled()
    mockCommand('unlock_biometric', () => new Promise(() => {}))
    render(<Quick />)
    putUp()
    await screen.findAllByTestId('quick-item')

    mockCommand('list_entries', locked)
    act(() => emitEvent(EVENTS.vaultLocked, { epoch: 5 }))
    await screen.findByTestId('quick-unlock')
    expect(calls('unlock_biometric')).toEqual([])

    putUp()
    await waitFor(() => expect(calls('unlock_biometric')).toHaveLength(1))
  })
})

describe('the quick window over an open vault', () => {
  // A read that fails says nothing about the rows of the last showing: they
  // stay out of reach until a read lands.
  it('keeps the last showing out of reach when this one cannot be read', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    mockCommand('list_entries', () => Promise.reject({ kind: 'other', message: 'no' }))
    mockCommand('reveal_entry', () => loginEntry({ id: 'b', password: 'old' }))
    putUp()
    await waitFor(() => expect(calls('list_entries').length).toBeGreaterThan(1))

    expect(screen.queryAllByTestId('quick-item')).toEqual([])
    expect(screen.queryByTestId('quick-empty')).not.toBeInTheDocument()
    await userEvent.type(field(), '{Enter}')
    expect(calls('reveal_entry')).toEqual([])

    listing([rows[0]])
    putUp()
    expect(await screen.findAllByTestId('quick-item')).toHaveLength(1)
  })

  // The rows of the last showing may be ones the main window has since
  // changed: until this showing's are read there are none to see or to act on.
  it('offers nothing of the last showing until this one is read', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    let answer: (value: unknown) => void = () => {}
    mockCommand('list_entries', () => new Promise(resolve => (answer = resolve)))
    mockCommand('reveal_entry', () => loginEntry({ id: 'b', password: 'old' }))
    putUp()

    expect(screen.queryAllByTestId('quick-item')).toEqual([])
    await userEvent.type(field(), '{Enter}')
    expect(calls('reveal_entry')).toEqual([])

    await act(async () => answer({ entries: [rows[0]], session: 0 }))
    expect(screen.getAllByTestId('quick-item')).toHaveLength(1)
  })

  it('opens on the favorites, then what changed last', async () => {
    listing(rows)
    render(<Quick />)

    const favorites = await screen.findByRole('group', { name: 'Favorites' })
    const recent = screen.getByRole('group', { name: 'Recently edited' })
    expect(within(favorites).getAllByTestId('quick-item').map(row => row.textContent)).toEqual([
      expect.stringContaining('Bank')
    ])
    expect(within(recent).getAllByTestId('quick-item')).toHaveLength(2)
    expect(within(recent).getAllByTestId('quick-item')[0]).toHaveTextContent('GitHub')
  })

  it('narrows to what the query matches, and points the field at the focused row', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    await userEvent.type(field(), 'githb')

    const found = screen.getAllByTestId('quick-item')
    expect(found).toHaveLength(1)
    expect(found[0]).toHaveTextContent('GitHub')
    expect(field()).toHaveAttribute('aria-activedescendant', found[0].id)
  })

  it('copies the focused item’s secret on ⏎, says so, and goes', async () => {
    listing(rows)
    mockCommand('reveal_entry', () => loginEntry({ id: 'g', password: 'hunter2' }))
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    // Bank (the one favorite) leads; the next row down is GitHub.
    await userEvent.keyboard('{ArrowDown}{Enter}')

    await waitFor(() => expect(calls('copy_to_clipboard')[0]).toMatchObject({ value: 'hunter2' }))
    expect(calls('reveal_entry')).toEqual([{ id: 'g' }])
    expect(await screen.findByTestId('quick-note')).toHaveTextContent('Copied')
    await waitFor(() => expect(calls('quick_hide')).toHaveLength(1))
  })

  it('stays up when there is nothing to copy', async () => {
    listing(rows)
    mockCommand('reveal_entry', () => loginEntry({ id: 'b', password: '' }))
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    await userEvent.keyboard('{Enter}')

    expect(await screen.findByTestId('quick-note')).toHaveTextContent('Nothing to copy')
    expect(calls('quick_hide')).toEqual([])
  })

  it('opens the item’s actions on →, steps back on Esc, and goes on the next Esc', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    await userEvent.keyboard('{ArrowRight}')
    const actions = screen.getAllByTestId('quick-action')
    expect(actions.map(row => row.textContent)).toEqual([
      'Copy password',
      'Copy username',
      'Copy one-time code',
      'Copy password and one-time code',
      'Open website',
      'Open in Rowel'
    ])

    await userEvent.keyboard('{Escape}')
    expect(screen.queryByTestId('quick-actions')).not.toBeInTheDocument()
    expect(calls('quick_hide')).toEqual([])

    await userEvent.keyboard('{Escape}')
    expect(calls('quick_hide')).toHaveLength(1)
  })

  it('hands "Open in Rowel" to the main window', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    await userEvent.keyboard('{Tab}{ArrowUp}{Enter}')

    await waitFor(() => expect(calls('quick_open_item')).toEqual([{ id: 'b' }]))
  })

  it('goes when focus does', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    fireEvent.blur(window)

    expect(calls('quick_hide')).toHaveLength(1)
  })

  it('starts over, on a fresh read, each time it is put up', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')
    await userEvent.type(field(), 'bank')
    const reads = calls('list_entries').length

    act(() => emitEvent(EVENTS.quickShown, undefined))

    await waitFor(() => expect(field()).toHaveValue(''))
    expect(calls('list_entries').length).toBe(reads + 1)
  })

  it('empties on a lock', async () => {
    listing(rows)
    render(<Quick />)
    await screen.findAllByTestId('quick-item')

    act(() => emitEvent(EVENTS.vaultLocked, { epoch: 9 }))

    expect(screen.getByTestId('quick-unlock')).toBeInTheDocument()
    expect(screen.queryByTestId('quick-item')).not.toBeInTheDocument()
  })
})
