import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import { setView, useUi, useVault } from '@/store'
import { copyTitle } from '@/services/duplicate'
import { loginEntry, loginMeta, withEntries } from './utils'
import { calls, mockCommand } from './ipc'
import { setLayout } from './layout'

const rows = () => screen.queryAllByTestId('entry-item')
const open = (title: string) =>
  userEvent.click(rows().find(row => row.textContent?.includes(title))!)

const duplicated = (skipped = 0) =>
  mockCommand('duplicate_entry', ({ title }) => ({
    entry: loginMeta({ id: 'l2', title: title as string }),
    attachmentsSkipped: skipped
  }))

const duplicateFromMenu = async () => {
  await userEvent.click(await screen.findByTestId('more-actions-button'))
  await userEvent.click(screen.getByTestId('duplicate-entry-button'))
}

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('reveal_entry', ({ id }) => loginEntry({ id: id as string }))
})

describe('copyTitle', () => {
  // As the Finder names a copied file.
  it('names a copy, and numbers it while the name is taken', () => {
    expect(copyTitle('Bank', new Set(['Bank']))).toBe('Bank copy')
    expect(copyTitle('Bank', new Set(['Bank', 'Bank copy']))).toBe('Bank copy 2')
    expect(copyTitle('Bank', new Set(['Bank copy', 'Bank copy 2']))).toBe('Bank copy 3')
  })
})

describe('Duplicate', () => {
  it('copies the item in the core and opens the copy for editing', async () => {
    duplicated()
    withEntries([loginMeta()])
    render(<Main />)
    await open('Google')
    await duplicateFromMenu()

    expect(calls('duplicate_entry')).toEqual([{ id: 'l1', title: 'Google copy' }])
    await waitFor(() => expect(useVault.getState().currentId).toBe('l2'))
    expect(useVault.getState().editing).toBe(true)
    expect(rows().map(row => row.textContent)).toEqual(
      expect.arrayContaining([expect.stringContaining('Google copy')])
    )
    expect(await screen.findByTestId('entry-sheet')).toBeInTheDocument()
  })

  // A copy has no star, and Favorites lists only starred rows: the copy is
  // opened where it can be seen, in All Items, rather than in a list that
  // does not hold it. A kind or tag filter that would hide it gives way too.
  it('opens the copy in All Items when Favorites would not list it', async () => {
    duplicated()
    withEntries([loginMeta({ favorite: true })])
    render(<Main />)
    act(() => setView('favorites'))
    await open('Google')
    await duplicateFromMenu()

    await waitFor(() => expect(useVault.getState().currentId).toBe('l2'))
    expect(useUi.getState().view).toBe('items')
    expect(useVault.getState().editing).toBe(true)
    expect(rows().map(row => row.textContent)).toEqual(
      expect.arrayContaining([expect.stringContaining('Google copy')])
    )
  })

  it('numbers the copy when the name is taken', async () => {
    duplicated()
    withEntries([loginMeta(), loginMeta({ id: 'l9', title: 'Google copy' })])
    render(<Main />)
    await open('Google')
    await duplicateFromMenu()

    expect(calls('duplicate_entry')).toEqual([{ id: 'l1', title: 'Google copy 2' }])
  })

  it('says so when the files were left behind', async () => {
    duplicated(2)
    withEntries([loginMeta()])
    render(<Main />)
    await open('Google')
    await duplicateFromMenu()

    expect(await screen.findByTestId('notice-toast')).toHaveTextContent(
      'The copy was made without its attachments: they do not fit in this lockbox.'
    )
  })

  it('says so when the copy could not be made, and stays on the item', async () => {
    mockCommand('duplicate_entry', () => Promise.reject({ kind: 'other', message: 'x' }))
    withEntries([loginMeta()])
    render(<Main />)
    await open('Google')
    await duplicateFromMenu()

    expect(await screen.findByTestId('notice-toast')).toHaveTextContent(
      'Could not duplicate. Please try again.'
    )
    expect(useVault.getState().currentId).toBe('l1')
    expect(useVault.getState().editing).toBe(false)
  })

  it('is not offered for an item of a kind this build does not know', async () => {
    withEntries([loginMeta({ id: 'v1', type: 'vehicle', title: 'Car', urlHost: '' })])
    render(<Main />)
    await open('Car')

    await userEvent.click(await screen.findByTestId('more-actions-button'))
    expect(screen.queryByTestId('duplicate-entry-button')).not.toBeInTheDocument()
  })

  it('is in the phone’s menu too', async () => {
    setLayout('compact')
    duplicated()
    withEntries([loginMeta()])
    render(<Main />)
    await open('Google')

    expect(await screen.findByTestId('entry-screen')).toBeInTheDocument()
    await duplicateFromMenu()

    expect(calls('duplicate_entry')).toEqual([{ id: 'l1', title: 'Google copy' }])
    await waitFor(() => expect(useVault.getState().editing).toBe(true))
  })
})
