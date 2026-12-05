import type { Audit, AuditItem } from '@/api/tools'
import { ISSUES, issuesOf, type IssueKind } from './issues'

// zxcvbn's 3 is "safely unguessable" and 4 earns nothing more here, so a
// lockbox of good unique passwords reaches 100.
const FULL_STRENGTH = 3

// The most the score can be while any password is breached: one under the 70
// from which ScoreRing inks its arc good (and the audit's verdict reads
// "Strong"), so a breach always shows, however many clean passwords sit
// beside it.
const BREACHED_CAP = 69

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

// How many entries the breach check has no answer for: it was off when the
// audit ran, or the lookup failed.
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
