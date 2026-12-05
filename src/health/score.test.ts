import { describe, it, expect } from 'vitest'
import type { Audit, AuditItem } from '@/api/tools'
import {
  PENDING,
  alertOf,
  attentionCount,
  bandOf,
  distribution,
  fullyChecked,
  healthScore,
  healthyCount,
  issueCounts,
  pendingCount,
  unansweredCount,
  verdictOf
} from './score'

const item = (overrides: Partial<AuditItem> = {}): AuditItem => ({
  score: 4,
  isWeak: false,
  isRepeating: false,
  breached: false,
  ...overrides
})

const audit = (...items: AuditItem[]): Audit =>
  Object.fromEntries(items.map((value, index) => [`e${index}`, value]))

const weak = item({ score: 1, isWeak: true })
const reused = item({ isRepeating: true, reuseGroup: 1 })
const breached = item({ breached: true, breachCount: 12 })

describe('healthScore', () => {
  it('has nothing to score in an empty audit', () => {
    expect(healthScore({})).toBeNull()
  })

  it('gives good unique passwords full marks', () => {
    expect(healthScore(audit(item(), item({ score: 3 })))).toBe(100)
  })

  it('scores strength up to zxcvbn 3', () => {
    expect(healthScore(audit(item({ score: 0, isWeak: true })))).toBe(0)
    expect(healthScore(audit(weak))).toBe(33)
    expect(healthScore(audit(item({ score: 2, isWeak: true })))).toBe(67)
  })

  it('halves a reused password', () => {
    expect(healthScore(audit(reused, reused))).toBe(50)
    expect(healthScore(audit(item({ score: 2, isWeak: true, isRepeating: true })))).toBe(33)
  })

  it('halves a password sent unencrypted, on top of reuse', () => {
    expect(healthScore(audit(item({ unsecured: true })))).toBe(50)
    expect(healthScore(audit(item({ unsecured: true, isRepeating: true })))).toBe(25)
  })

  it('zeroes a breached password, however strong', () => {
    expect(healthScore(audit(breached))).toBe(0)
    expect(healthScore(audit(breached, item()))).toBe(50)
  })

  // 99 clean entries and one breached one would round to 99.
  it('keeps the score under the good band while anything is breached', () => {
    const clean = Array.from({ length: 99 }, () => item())
    expect(healthScore(audit(...clean, breached))).toBe(69)
  })

  it('reads a clean breach count as no breach', () => {
    expect(healthScore(audit(item({ breachCount: 0 })))).toBe(100)
  })
})

describe('healthyCount', () => {
  it('counts the entries with no issue at all', () => {
    expect(healthyCount(audit(item(), item({ score: 3 }), weak, reused, breached))).toBe(2)
    expect(healthyCount({})).toBe(0)
  })
})

// `item()` carries no breach count: the check was off, or its lookup failed.
const clean = item({ breachCount: 0 })

describe('issueCounts', () => {
  it('counts each issue, an entry with two under both', () => {
    const both = item({ score: 1, isWeak: true, isRepeating: true, reuseGroup: 2 })
    expect(issueCounts(audit(weak, reused, reused, breached, both, item()))).toEqual({
      breached: 1,
      reused: 3,
      weak: 2,
      unsecured: 0
    })
  })

  it('is all zeroes for an empty audit', () => {
    expect(issueCounts({})).toEqual({ breached: 0, reused: 0, weak: 0, unsecured: 0 })
  })

  it('says none were breached only when every entry was checked', () => {
    expect(issueCounts(audit(clean, clean)).breached).toBe(0)
  })

  it('has no breached figure when none was found and some went unchecked', () => {
    expect(issueCounts(audit(item(), item())).breached).toBeNull()
    expect(issueCounts(audit(clean, item())).breached).toBeNull()
    // The checks that always answer keep their figures.
    expect(issueCounts(audit(clean, item()))).toMatchObject({ reused: 0, weak: 0 })
  })

  it('counts the breaches found, even where other lookups failed', () => {
    expect(issueCounts(audit(breached, clean)).breached).toBe(1)
    expect(issueCounts(audit(breached, breached, item())).breached).toBe(2)
  })
})

describe('attentionCount', () => {
  it('counts the entries with any issue, each once however many it has', () => {
    const both = item({ score: 1, isWeak: true, isRepeating: true })
    expect(attentionCount(audit(item(), weak, reused, breached, both))).toBe(4)
    expect(attentionCount({})).toBe(0)
  })
})

describe('bandOf', () => {
  it('is good from 70 and warn from 40', () => {
    expect(bandOf(100)).toBe('good')
    expect(bandOf(70)).toBe('good')
    expect(bandOf(69)).toBe('warn')
    expect(bandOf(40)).toBe('warn')
    expect(bandOf(39)).toBe('bad')
    expect(bandOf(0)).toBe('bad')
  })
})

describe('distribution', () => {
  it('counts every entry once, by its worst issue', () => {
    const breachedAndWeak = item({ score: 1, isWeak: true, breached: true, breachCount: 1 })
    expect(distribution(audit(item(), item(), weak, reused, breached, breachedAndWeak))).toEqual({
      good: 2,
      warn: 2,
      bad: 2
    })
    expect(distribution({})).toEqual({ good: 0, warn: 0, bad: 0 })
  })

  it('has no breached band when none was found and some went unchecked', () => {
    expect(distribution(audit(clean, item(), weak))).toEqual({ good: 2, warn: 1, bad: null })
    const checkedWeak = item({ score: 1, isWeak: true, breachCount: 0 })
    expect(distribution(audit(clean, checkedWeak))).toEqual({ good: 1, warn: 1, bad: 0 })
    expect(distribution(audit(breached, item()))).toEqual({ good: 1, warn: 0, bad: 1 })
  })
})

describe('alertOf', () => {
  it('is bad for any breach, warn for any other issue, and nothing when clean', () => {
    expect(alertOf(audit(item(), weak, breached))).toBe('bad')
    expect(alertOf(audit(item(), weak, reused))).toBe('warn')
    expect(alertOf(audit(item()))).toBeNull()
    expect(alertOf({})).toBeNull()
  })
})

describe('unansweredCount', () => {
  it('counts the entries the breach check has no answer for', () => {
    expect(unansweredCount(audit(item(), weak, clean, breached), 'breached')).toBe(2)
  })

  it('reads a clean count as checked', () => {
    expect(unansweredCount(audit(clean, clean), 'breached')).toBe(0)
    expect(unansweredCount({}, 'breached')).toBe(0)
  })

  it('is nothing for a check that always answers', () => {
    expect(unansweredCount(audit(item(), item()), 'weak')).toBe(0)
  })
})

describe('fullyChecked', () => {
  it('is whether every check answered for every entry', () => {
    expect(fullyChecked(audit(clean, breached))).toBe(true)
    expect(fullyChecked(audit(clean, item()))).toBe(false)
    expect(fullyChecked({})).toBe(true)
  })
})

describe('verdictOf', () => {
  it('is all clear only when nothing at all was found', () => {
    expect(verdictOf(audit(clean, item({ score: 3, breachCount: 0 })))).toBe('clear')
  })

  // Not looked up for leaks is not clear of them: the band says how strong.
  it('is strong, not all clear, when nothing was found but some went unchecked', () => {
    expect(verdictOf(audit(item(), item({ score: 3 })))).toBe('strong')
    expect(verdictOf(audit(clean, item()))).toBe('strong')
  })

  it('words the score by its band otherwise', () => {
    const clean = Array.from({ length: 20 }, () => item())
    expect(verdictOf(audit(...clean, weak))).toBe('strong')
    expect(verdictOf(audit(item(), breached))).toBe('attention')
    expect(verdictOf(audit(weak, breached))).toBe('risk')
  })

  it('has nothing to say about an empty audit', () => {
    expect(verdictOf({})).toBeNull()
  })
})

// An entry written since the audit was asked for stands in it as pending.
describe('a pending entry', () => {
  const checked = item({ breachCount: 0 })

  it('counts as neither healthy nor as needing attention', () => {
    const lockbox = audit(checked, PENDING)
    expect(pendingCount(lockbox)).toBe(1)
    expect(healthyCount(lockbox)).toBe(1)
    expect(attentionCount(lockbox)).toBe(0)
    expect(distribution(lockbox).good).toBe(1)
  })

  // A score and a verdict speak for the whole lockbox, so there is neither.
  it('leaves the lockbox with no score and no verdict', () => {
    expect(healthScore(audit(checked, PENDING))).toBeNull()
    expect(verdictOf(audit(checked, PENDING))).toBeNull()
    expect(healthScore(audit(weak, PENDING))).toBeNull()
  })

  it('leaves no figure of zero and no all-clear for the lockbox', () => {
    const lockbox = audit(checked, PENDING)
    expect(issueCounts(lockbox)).toEqual({
      breached: null,
      reused: null,
      weak: null,
      unsecured: null
    })
    expect(fullyChecked(lockbox)).toBe(false)
  })

  it('does not hide what was found', () => {
    expect(issueCounts(audit(weak, PENDING)).weak).toBe(1)
  })
})
