import { describe, it, expect, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import Main from '@/components/Main'
import { searchEntries, searchIndex } from '@/services/entries'
import { setFilterQuery } from '@/store'
import { loginMeta, withEntries } from './utils'

vi.mock('@/services/entries', async orig => {
  const actual = await orig<typeof import('@/services/entries')>()
  return {
    ...actual,
    searchIndex: vi.fn(actual.searchIndex),
    searchEntries: vi.fn(actual.searchEntries)
  }
})

// Health's rows and the other lockboxes' are searched too, and are empty here:
// the searches that matched something are the list's own.
const searches = () =>
  vi.mocked(searchEntries).mock.results.filter(({ value }) => value.length > 0)
const indexes = () => vi.mocked(searchIndex).mock.calls.filter(([rows]) => rows.length > 0)

describe('useVisibleEntries', () => {
  // The list, its keyboard and the empty states all ask for the same rows.
  it('searches once per query, over one index, for everything on screen', () => {
    withEntries([loginMeta(), loginMeta({ id: 'l2', title: 'Monzo', urlHost: 'monzo.com' })])
    render(<Main />)

    act(() => setFilterQuery('mon'))
    expect(screen.getAllByTestId('entry-item')).toHaveLength(1)
    expect(searches()).toHaveLength(1)

    act(() => setFilterQuery('monz'))
    expect(searches()).toHaveLength(2)
    expect(indexes()).toHaveLength(1)
  })
})
