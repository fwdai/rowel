import { describe, it, expect } from 'vitest'
import type { Audit, AuditItem } from '@/api/tools'
import { inFilter, issueRows, reuseClusters, reuseSiblings } from './rows'

const item = (overrides: Partial<AuditItem> = {}): AuditItem => ({
  score: 4,
  isWeak: false,
  isRepeating: false,
  breached: false,
  ...overrides
})

const weak = (overrides: Partial<AuditItem> = {}) => item({ score: 1, isWeak: true, ...overrides })
const reused = (group: number, overrides: Partial<AuditItem> = {}) =>
  item({ isRepeating: true, reuseGroup: group, ...overrides })
const breached = (overrides: Partial<AuditItem> = {}) =>
  item({ breached: true, breachCount: 3, ...overrides })

const entry = (id: string, title = id) => ({ id, title })
const ids = (rows: { id: string }[]) => rows.map(row => row.id)

describe('inFilter', () => {
  it('takes any issue under all, and only its own under a kind', () => {
    const both = weak({ isRepeating: true, reuseGroup: 1 })
    expect(inFilter(both, 'all')).toBe(true)
    expect(inFilter(both, 'weak')).toBe(true)
    expect(inFilter(both, 'reused')).toBe(true)
    expect(inFilter(both, 'breached')).toBe(false)
    expect(inFilter(item(), 'all')).toBe(false)
    expect(inFilter(undefined, 'all')).toBe(false)
  })
})

describe('issueRows', () => {
  it('lists each entry with an issue once, and none without', () => {
    const audit: Audit = {
      a: weak({ isRepeating: true, reuseGroup: 1, breached: true }),
      b: reused(1),
      c: item()
    }
    const rows = issueRows([entry('a'), entry('b'), entry('c'), entry('d')], audit, 'all')
    expect(ids(rows)).toEqual(['a', 'b'])
  })

  it('narrows to one kind, whatever else the entry has', () => {
    const audit: Audit = { a: weak({ breached: true }), b: weak(), c: reused(1) }
    const entries = [entry('a'), entry('b'), entry('c')]
    expect(ids(issueRows(entries, audit, 'weak'))).toEqual(['a', 'b'])
    expect(ids(issueRows(entries, audit, 'breached'))).toEqual(['a'])
  })

  it('puts the worst issue first, then more issues, then the title', () => {
    const audit: Audit = {
      weakOnly: weak(),
      reusedOnly: reused(1),
      reusedAndWeak: reused(2, { score: 1, isWeak: true }),
      breachedOnly: breached(),
      alsoWeak: weak()
    }
    const entries = [
      entry('weakOnly', 'Zed'),
      entry('alsoWeak', 'Ada'),
      entry('reusedOnly', 'Bank'),
      entry('reusedAndWeak', 'Shop'),
      entry('breachedOnly', 'Mail')
    ]
    expect(ids(issueRows(entries, audit, 'all'))).toEqual([
      'breachedOnly',
      'reusedAndWeak',
      'reusedOnly',
      'alsoWeak',
      'weakOnly'
    ])
  })

  it('leaves out entries the audit has not seen', () => {
    expect(issueRows([entry('x')], {}, 'all')).toEqual([])
  })
})

describe('reuseClusters', () => {
  it('gathers the entries that share a password, largest group first', () => {
    const audit: Audit = {
      a: reused(1),
      b: reused(2),
      c: reused(1),
      d: reused(2),
      e: reused(2),
      f: weak()
    }
    const entries = ['a', 'b', 'c', 'd', 'e', 'f'].map(id => entry(id))
    expect(reuseClusters(entries, audit).map(ids)).toEqual([
      ['b', 'd', 'e'],
      ['a', 'c']
    ])
  })

  it('breaks a tie in size by the worst issue among the members', () => {
    const audit: Audit = {
      a: reused(1),
      b: reused(1),
      c: reused(2),
      d: reused(2, { breached: true, breachCount: 9 })
    }
    const entries = ['a', 'b', 'c', 'd'].map(id => entry(id))
    expect(reuseClusters(entries, audit).map(ids)).toEqual([
      ['d', 'c'],
      ['a', 'b']
    ])
  })

  it('orders each group as the list does', () => {
    const audit: Audit = {
      a: reused(1),
      b: reused(1, { score: 1, isWeak: true }),
      c: reused(1)
    }
    const entries = [entry('a', 'Zoo'), entry('b', 'Mid'), entry('c', 'Art')]
    expect(reuseClusters(entries, audit).map(ids)).toEqual([['b', 'c', 'a']])
  })

  it('leaves an entry reused without a group on its own', () => {
    const audit: Audit = { a: item({ isRepeating: true }), b: reused(1), c: reused(1) }
    const entries = ['a', 'b', 'c'].map(id => entry(id))
    expect(reuseClusters(entries, audit).map(ids)).toEqual([['b', 'c'], ['a']])
  })

  // Thousands of logins behind one password are a real lockbox (an imported
  // default): every member lands in its group once, in list order.
  it('gathers a large group whole, beside a small one', () => {
    const name = (prefix: string, i: number) => `${prefix}${String(i).padStart(4, '0')}`
    const big = Array.from({ length: 3000 }, (_, i) => name('big', i))
    const small = Array.from({ length: 40 }, (_, i) => name('small', i))
    const audit: Audit = Object.fromEntries([
      ...big.map(id => [id, reused(7)]),
      ...small.map(id => [id, reused(3)])
    ])
    // Interleaved and reversed, so the order that comes out is the clustering's.
    const entries = big
      .flatMap((id, i) => (i < small.length ? [id, small[i]] : [id]))
      .reverse()
      .map(id => entry(id))

    expect(reuseClusters(entries, audit).map(ids)).toEqual([big, small])
  })

  // An entry whose fellows have no result yet (rewritten, their audit still
  // out) has nobody known to share with, and is listed on its own.
  it('lists a reused entry alone when the others in its group have no result', () => {
    const audit: Audit = { a: reused(1) }
    expect(reuseClusters([entry('a'), entry('b')], audit).map(ids)).toEqual([['a']])
  })
})

describe('reuseSiblings', () => {
  const audit: Audit = {
    a: reused(1),
    b: reused(1, { score: 1, isWeak: true }),
    c: reused(1),
    d: reused(2),
    e: reused(2),
    f: item({ isRepeating: true }),
    g: weak()
  }
  const entries = [
    entry('a', 'Zoo'),
    entry('b', 'Mid'),
    entry('c', 'Art'),
    entry('d'),
    entry('e'),
    entry('f'),
    entry('g')
  ]

  it('is the rest of the entry’s cluster, in the order the cluster lists them', () => {
    expect(ids(reuseSiblings(entries, audit, 'a'))).toEqual(['b', 'c'])
    expect(ids(reuseSiblings(entries, audit, 'b'))).toEqual(['c', 'a'])
    expect(ids(reuseSiblings(entries, audit, 'd'))).toEqual(['e'])
  })

  it('is nobody for an entry that is not reused, has no group, or is unknown', () => {
    expect(reuseSiblings(entries, audit, 'g')).toEqual([])
    expect(reuseSiblings(entries, audit, 'f')).toEqual([])
    expect(reuseSiblings(entries, audit, 'nope')).toEqual([])
  })

  it('names only the entries it was given', () => {
    expect(ids(reuseSiblings([entry('a'), entry('c')], audit, 'a'))).toEqual(['c'])
  })
})
