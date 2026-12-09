import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import { setView, useUi, usePrefs, useVault } from '@/store'
import { withEntries, loginMeta } from './utils'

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
    // new SSH key · new API key · new env file · add a secret · generate a
    // password · lock vault · toggle theme · lockbox health · settings — twelve
    // moves down from the first.
    await userEvent.keyboard(
      '{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{Enter}'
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
