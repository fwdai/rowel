import { describe, it, expect } from 'vitest'
import type { AuditItem } from '@/api/tools'
import { ISSUES, issueOf, issuesOf, rankOf, toneOf, worstIssue } from './issues'

const item = (overrides: Partial<AuditItem> = {}): AuditItem => ({
  score: 4,
  isWeak: false,
  isRepeating: false,
  breached: false,
  ...overrides
})

describe('issuesOf', () => {
  it('lists every issue an entry has, most urgent first', () => {
    const all = item({
      score: 1,
      isWeak: true,
      isRepeating: true,
      reuseGroup: 1,
      breached: true,
      unsecured: true
    })
    expect(issuesOf(all)).toEqual(['breached', 'reused', 'weak', 'unsecured'])
    expect(issuesOf(item({ score: 1, isWeak: true, isRepeating: true }))).toEqual([
      'reused',
      'weak'
    ])
  })

  it('finds nothing on a clean entry or one the audit skipped', () => {
    expect(issuesOf(item())).toEqual([])
    expect(issuesOf(undefined)).toEqual([])
  })
})

describe('worstIssue', () => {
  it('is the most urgent issue, or null', () => {
    expect(worstIssue(item({ isWeak: true, breached: true, breachCount: 3 }))).toBe('breached')
    expect(worstIssue(item({ isWeak: true, isRepeating: true }))).toBe('reused')
    expect(worstIssue(item({ isWeak: true }))).toBe('weak')
    expect(worstIssue(item())).toBeNull()
    expect(worstIssue(undefined)).toBeNull()
  })
})

describe('toneOf', () => {
  it('inks a breach bad and the rest as a warning', () => {
    expect(toneOf('breached')).toBe('bad')
    expect(toneOf('reused')).toBe('warn')
    expect(toneOf('weak')).toBe('warn')
  })
})

describe('rankOf', () => {
  it('is the severity order, most urgent first', () => {
    expect(rankOf('breached')).toBe(0)
    expect(rankOf('reused')).toBe(1)
    expect(rankOf('weak')).toBe(2)
  })
})

describe('issueOf', () => {
  it('carries a title, a meaning and advice for every kind', () => {
    for (const { kind } of ISSUES) {
      expect(issueOf(kind).title).not.toBe('')
      expect(issueOf(kind).meaning).not.toBe('')
      expect(issueOf(kind).advice).not.toBe('')
    }
    expect(issueOf('breached').title).toBe('Breached')
  })
})
