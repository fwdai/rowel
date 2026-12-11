import { describe, it, expect } from 'vitest'
import type { EntryMeta } from '@/api/types'
import { itemSections } from './itemResults'

const item = (id: string, overrides: Partial<EntryMeta> = {}): EntryMeta => ({
  id,
  type: 'login',
  title: id,
  tags: [],
  urlHost: '',
  favorite: false,
  updatedAt: '2024-01-01T00:00:00.000Z',
  ...overrides
})

const ids = (entries: EntryMeta[]) => entries.map(entry => entry.id)

describe('itemSections', () => {
  const rows = [
    item('Zoom', { favorite: true, updatedAt: '2024-03-01T00:00:00.000Z' }),
    item('Bank', { favorite: true, updatedAt: '2024-01-01T00:00:00.000Z' }),
    item('Mail', { updatedAt: '2024-02-01T00:00:00.000Z' }),
    item('Shop', { updatedAt: '2024-04-01T00:00:00.000Z' }),
    item('Notes', { type: 'note', updatedAt: '2023-12-01T00:00:00.000Z' })
  ]

  // Starred A–Z, so they stay where the hand learned them; the rest newest first.
  it('opens on the favorites, then everything else by when it last changed', () => {
    const sections = itemSections(rows, '')

    expect(sections.map(section => section.id)).toEqual(['favorites', 'recent'])
    expect(ids(sections[0].entries)).toEqual(['Bank', 'Zoom'])
    expect(ids(sections[1].entries)).toEqual(['Shop', 'Mail', 'Notes'])
  })

  it('leaves out a run with nothing in it', () => {
    const sections = itemSections(rows.filter(row => !row.favorite), '  ')

    expect(sections.map(section => section.id)).toEqual(['recent'])
  })

  it('holds each run to the limit', () => {
    const sections = itemSections(rows, '', { limit: 1 })

    expect(sections.map(section => ids(section.entries))).toEqual([['Bank'], ['Shop']])
  })

  it('ranks a query over title, site, username and tags, forgiving a typo', () => {
    const searched = [
      item('a', { title: 'GitHub' }),
      item('b', { title: 'Work', urlHost: 'github.com' }),
      item('c', { title: 'Mail', username: 'gihub-bot' }),
      item('d', { title: 'Code', tags: ['github'] }),
      item('e', { title: 'Bank' })
    ]

    const [matches, ...rest] = itemSections(searched, 'githb')

    expect(rest).toEqual([])
    expect(matches.id).toBe('matches')
    expect(ids(matches.entries)).toEqual(expect.arrayContaining(['a', 'b', 'd']))
    expect(ids(matches.entries)).not.toContain('e')
  })

  it('finds nothing to list when nothing matches', () => {
    expect(itemSections(rows, 'qqqqqq')).toEqual([])
  })
})
