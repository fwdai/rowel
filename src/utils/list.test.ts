import { describe, it, expect } from 'vitest'
import { joinList } from './list'

describe('joinList', () => {
  it('keeps the items and puts the locale’s own words between them', () => {
    const a = { name: 'a' }
    const b = { name: 'b' }
    const c = { name: 'c' }
    expect(joinList([a, b, c], 'en-US')).toEqual([a, ', ', b, ', and ', c])
    expect(joinList([a, b, c], 'de-DE')).toEqual([a, ', ', b, ' und ', c])
    expect(joinList([a, b], 'ru-RU')).toEqual([a, ' и ', b])
  })

  it('leaves a single item, and nothing, alone', () => {
    expect(joinList(['only'], 'en-US')).toEqual(['only'])
    expect(joinList([], 'en-US')).toEqual([])
  })
})
