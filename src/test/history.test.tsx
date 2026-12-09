import { describe, it, expect, beforeEach, vi } from 'vitest'
import { screen, render, within, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import type { EntryMeta } from '@/api/types'
import { restoreVersion, useUi, useVault } from '@/store'
import { loginEntry, loginMeta, withEntries } from './utils'
import { calls, mockCommand } from './ipc'
import { setLayout } from './layout'

const VERSIONS = [
  { id: 7, replacedAt: '2026-12-08T10:30:00.000Z' },
  { id: 3, replacedAt: '2026-12-01T09:00:00.000Z' }
]

const withHistory = loginMeta({ hasHistory: true })

const open = async (row: EntryMeta) => {
  withEntries([row])
  render(<Main />)
  await userEvent.click(screen.getByTestId('entry-item'))
}

// The pane draws its actions once the reveal has landed.
const openMenu = async () => userEvent.click(await screen.findByTestId('more-actions-button'))

const openHistory = async () => {
  await openMenu()
  await userEvent.click(screen.getByTestId('entry-history-button'))
  return screen.findByTestId('entry-history-list')
}

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('reveal_entry', ({ id }) => loginEntry({ id: id as string, password: 'current' }))
  mockCommand('list_entry_versions', () => VERSIONS)
  mockCommand('reveal_entry_version', ({ id, version }) =>
    loginEntry({
      id: id as string,
      password: `password of version ${String(version)}`,
      passwordHistory: [{ password: 'older still', replacedAt: '2026-11-01T00:00:00.000Z' }]
    })
  )
})

describe("an item's history", () => {
  it('is in the More menu only when the item has some', async () => {
    await open(loginMeta())
    await openMenu()
    expect(screen.getByTestId('edit-entry-button')).toBeInTheDocument()
    expect(screen.queryByTestId('entry-history-button')).not.toBeInTheDocument()
  })

  it('is offered for an item with past versions', async () => {
    await open(withHistory)
    await openMenu()
    expect(screen.getByTestId('entry-history-button')).toHaveTextContent('History')
  })

  it('is not offered for a kind this build cannot draw', async () => {
    await open(loginMeta({ type: 'future_kind', hasHistory: true }))
    await openMenu()
    expect(screen.queryByTestId('entry-history-button')).not.toBeInTheDocument()
  })

  it('lists the past versions newest first, by when each was replaced', async () => {
    await open(withHistory)
    const list = await openHistory()

    expect(calls('list_entry_versions')).toEqual([{ id: 'l1' }])
    const rows = within(list).getAllByRole('button')
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveAccessibleName(/^Replaced 12\/08\/2026 /)
    expect(rows[1]).toHaveAccessibleName(/^Replaced 12\/01\/2026 /)
    expect(rows[0]).toHaveFocus()
    // Nothing a version held was asked for to list them.
    expect(calls('reveal_entry_version')).toEqual([])
  })

  it('opens a version read-only, marked as old, with its secret masked', async () => {
    await open(withHistory)
    await openHistory()
    await userEvent.click(screen.getByTestId('entry-history-version-1'))

    const version = await screen.findByTestId('entry-history-version')
    expect(calls('reveal_entry_version')).toEqual([{ id: 'l1', version: 3 }])
    expect(within(version).getByTestId('entry-history-old')).toHaveTextContent(
      'This is an old version of the item.'
    )
    expect(screen.getByRole('heading', { name: 'Past version' })).toBeInTheDocument()
    // Masked until revealed, like the item's own password.
    const password = await within(version).findByTestId('entry-value-password')
    expect(password).not.toHaveTextContent('password of version 3')
    await userEvent.click(within(version).getByTestId('reveal-password'))
    expect(password).toHaveTextContent('password of version 3')
    // Read faces only, and no password history to clear from here.
    expect(within(version).queryByRole('textbox')).not.toBeInTheDocument()
    expect(within(version).queryByTestId('password-history-toggle')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('entry-history-back'))
    expect(await screen.findByTestId('entry-history-list')).toBeInTheDocument()
  })

  it('restores a version as the item and closes', async () => {
    const restored = loginMeta({ hasHistory: true, updatedAt: '2026-12-09T12:00:00.000Z' })
    mockCommand('restore_entry_version', () => restored)
    await open(withHistory)
    await openHistory()
    await userEvent.click(screen.getByTestId('entry-history-version-0'))
    await screen.findByTestId('entry-history-version')
    await waitFor(() => expect(screen.getByTestId('entry-history-restore')).toBeEnabled())

    await userEvent.click(screen.getByTestId('entry-history-restore'))

    expect(calls('restore_entry_version')).toEqual([{ id: 'l1', version: 7 }])
    await waitFor(() => expect(screen.queryByTestId('entry-history')).not.toBeInTheDocument())
    expect(useUi.getState().historyFor).toBeNull()
    expect(useVault.getState().items).toEqual([restored])
  })

  it('lets a restore go whose answer comes back to another list', async () => {
    const restored = loginMeta({ hasHistory: true, updatedAt: '2026-12-09T12:00:00.000Z' })
    let answer: (meta: EntryMeta) => void = () => {}
    mockCommand(
      'restore_entry_version',
      () => new Promise<EntryMeta>(resolve => (answer = resolve))
    )
    await open(withHistory)
    const pending = restoreVersion('l1', 7)

    // A lock, or a switch to another lockbox, in between.
    useVault.setState({ items: [] })
    answer(restored)
    await pending

    expect(useVault.getState().items).toEqual([])
  })

  it('says so when a restore does not take, and stays open', async () => {
    mockCommand('restore_entry_version', () => Promise.reject({ kind: 'other', message: 'no' }))
    await open(withHistory)
    await openHistory()
    await userEvent.click(screen.getByTestId('entry-history-version-0'))
    await waitFor(() => expect(screen.getByTestId('entry-history-restore')).toBeEnabled())
    await userEvent.click(screen.getByTestId('entry-history-restore'))

    expect(
      await screen.findByText('Could not restore this version. Please try again.')
    ).toBeInTheDocument()
    expect(screen.getByTestId('entry-history-version')).toBeInTheDocument()
  })

  it('works the same on the phone', async () => {
    setLayout('compact')
    await open(withHistory)
    expect(await screen.findByTestId('entry-screen')).toBeInTheDocument()
    await openHistory()
    await userEvent.click(screen.getByTestId('entry-history-version-0'))
    expect(await screen.findByTestId('entry-history-version')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('entry-history-restore')).toBeEnabled())
    await userEvent.click(screen.getByTestId('entry-history-restore'))
    expect(calls('restore_entry_version')).toEqual([{ id: 'l1', version: 7 }])
  })
})
