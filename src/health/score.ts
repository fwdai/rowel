import type { Audit, AuditItem } from '@/api/tools'
import type { TKey } from '@/i18n'
import { ISSUES, issuesOf, toneOf, worstIssue, type IssueKind, type Tone } from './issues'

// zxcvbn's 3 is "safely unguessable" and 4 earns nothing more here, so a
// lockbox of good unique passwords reaches 100.
const FULL_STRENGTH = 3

// Where a score stands: good from 70, warn from 40, bad below. ScoreRing inks
// its arc by these and the verdict is worded by them.
export type Band = 'good' | Tone

const GOOD_FROM = 70
const WARN_FROM = 40

export const bandOf = (score: number): Band =>
  score >= GOOD_FROM ? 'good' : score >= WARN_FROM ? 'warn' : 'bad'

// The most the score can be while any password is breached: one under the
// good band, so a breach always shows, however many clean passwords sit
// beside it.
const BREACHED_CAP = GOOD_FROM - 1

// One entry's health, 0..1: its strength, halved when the password is reused,
// and nothing at all once it is breached.
const healthOf = (item: AuditItem) => {
  if (item.breached) return 0
  const strength = Math.min(item.score, FULL_STRENGTH) / FULL_STRENGTH
  return item.isRepeating ? strength * 0.5 : strength
}

// The lockbox as 0..100, or null when there is nothing to score.
export const healthScore = (audit: Audit): number | null => {
  const items = Object.values(audit)
  if (items.length === 0) return null
  const total = items.reduce((sum, item) => sum + healthOf(item), 0)
  const score = Math.round((total / items.length) * 100)
  return items.some(item => item.breached) ? Math.min(score, BREACHED_CAP) : score
}

// How many entries have each issue. An entry with two counts under both.
export const issueCounts = (audit: Audit): Record<IssueKind, number> => {
  const items = Object.values(audit)
  return Object.fromEntries(
    ISSUES.map(({ kind, has }) => [kind, items.filter(has).length])
  ) as Record<IssueKind, number>
}

// How many entries have no issue at all.
export const healthyCount = (audit: Audit): number =>
  Object.values(audit).filter(item => issuesOf(item).length === 0).length

// Every entry counted once, by its worst issue's tone: good when it has none.
export const distribution = (audit: Audit): Record<Band, number> => {
  const bands: Record<Band, number> = { good: 0, warn: 0, bad: 0 }
  for (const item of Object.values(audit)) {
    const worst = worstIssue(item)
    bands[worst ? toneOf(worst) : 'good'] += 1
  }
  return bands
}

// The lockbox's most urgent tone, or null when nothing needs doing.
export const alertOf = (audit: Audit): Tone | null => {
  const { bad, warn } = distribution(audit)
  return bad > 0 ? 'bad' : warn > 0 ? 'warn' : null
}

// How many passwords the breach check has no answer for: all of them while it
// is off, and those whose lookup failed while it is on.
export const uncheckedCount = (audit: Audit): number =>
  Object.values(audit).filter(item => item.breachCount === undefined).length

// The breached figure to show while monitoring is on, or undefined when the
// audit cannot give one. Any breach found is shown even if other lookups
// failed: it is a floor, and already worth acting on. Zero is shown only when
// every entry was checked, so a failed lookup never reads as "not breached".
export const breachedFigure = (audit: Audit): number | undefined => {
  const { breached } = issueCounts(audit)
  return breached > 0 || uncheckedCount(audit) === 0 ? breached : undefined
}

// The lockbox in a word. "All clear" only when nothing at all was found; past
// that the score's band decides.
export type Verdict = 'clear' | 'strong' | 'attention' | 'risk'

export const VERDICTS: Record<Verdict, TKey> = {
  clear: 'All clear',
  strong: 'Strong',
  attention: 'Needs attention',
  risk: 'At risk'
}

const BY_BAND: Record<Band, Verdict> = { good: 'strong', warn: 'attention', bad: 'risk' }

export const verdictOf = (audit: Audit): Verdict | null => {
  const score = healthScore(audit)
  if (score === null) return null
  return healthyCount(audit) === Object.keys(audit).length ? 'clear' : BY_BAND[bandOf(score)]
}
