import type { Audit, AuditItem } from '@/api/tools'
import type { TKey } from '@/i18n'
import {
  ISSUES,
  issueOf,
  issuesOf,
  toneOf,
  worstIssue,
  type Issue,
  type IssueKind,
  type Tone
} from './issues'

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

// One entry's health, 0..1: its strength, halved when the password is reused
// and again when it is sent unencrypted, and nothing at all once it is
// breached.
const healthOf = (item: AuditItem) => {
  if (item.breached) return 0
  const strength = Math.min(item.score, FULL_STRENGTH) / FULL_STRENGTH
  return strength * (item.isRepeating ? 0.5 : 1) * (item.unsecured ? 0.5 : 1)
}

/**
 * An entry awaiting its answer: written or added after the audit on screen was
 * asked for (the store puts it there, see "the audit" in `store/vault`). It
 * stands in the audit so that nothing here speaks for the whole lockbox while
 * one is out — no figure of zero, no "All clear" — and counts as neither
 * healthy nor as having an issue.
 */
export const PENDING: AuditItem = {
  score: 0,
  isWeak: false,
  isRepeating: false,
  breached: false,
  pending: true
}

// The entries the audit has an answer for.
const answered = (audit: Audit): AuditItem[] => Object.values(audit).filter(item => !item.pending)

// How many entries are awaiting their answer.
export const pendingCount = (audit: Audit): number =>
  Object.keys(audit).length - answered(audit).length

// The lockbox as 0..100, or null when there is none to give: nothing to score,
// or an entry pending — a score speaks for the whole lockbox, and with a
// password nobody has looked at there is no saying what it would be. It rates
// what the checks found: one with no answer (breach monitoring off) takes
// nothing off, and the verdict and the figures are what say it is missing.
export const healthScore = (audit: Audit): number | null => {
  const items = answered(audit)
  if (items.length === 0 || pendingCount(audit) > 0) return null
  const total = items.reduce((sum, item) => sum + healthOf(item), 0)
  const score = Math.round((total / items.length) * 100)
  return items.some(item => item.breached) ? Math.min(score, BREACHED_CAP) : score
}

/**
 * A count to show, or null where there is none to give. A count of what was
 * found is shown whatever else is missing: it is a floor, and already worth
 * acting on. Zero only when every check behind it answered for every
 * password, so a check that was off or failed never reads as "none found".
 */
export type Figure = number | null

const figure = (found: number, items: readonly AuditItem[], issues: readonly Issue[]): Figure =>
  found > 0 ||
  !items.some(item => item.pending || issues.some(issue => issue.unanswered?.(item)))
    ? found
    : null

// How many entries have each issue, as a figure. An entry with two counts
// under both.
export const issueCounts = (audit: Audit): Record<IssueKind, Figure> => {
  const items = Object.values(audit)
  return Object.fromEntries(
    ISSUES.map(issue => [issue.kind, figure(items.filter(issue.has).length, items, [issue])])
  ) as Record<IssueKind, Figure>
}

// How many passwords the check behind one issue has no answer for: for
// breaches, every one while monitoring is off and those whose lookup failed
// while it is on.
export const unansweredCount = (audit: Audit, kind: IssueKind): number => {
  const { unanswered } = issueOf(kind)
  return unanswered ? Object.values(audit).filter(unanswered).length : 0
}

// How many entries have no issue that was found: the healthy ones, as every
// count of them means it — nothing a check answered is wrong with them.
export const healthyCount = (audit: Audit): number =>
  answered(audit).filter(item => issuesOf(item).length === 0).length

// How many entries have any issue that was found.
export const attentionCount = (audit: Audit): number =>
  answered(audit).filter(item => issuesOf(item).length > 0).length

// Every entry counted once, by its worst issue's tone: good when none was
// found. A tone's band is a figure over the issues of that tone, so the band
// breaches fall in has none while the breach check has not answered.
export const distribution = (audit: Audit): Record<Band, Figure> => {
  const items = Object.values(audit)
  const found: Record<Band, number> = { good: 0, warn: 0, bad: 0 }
  for (const item of answered(audit)) {
    const worst = worstIssue(item)
    found[worst ? toneOf(worst) : 'good'] += 1
  }
  const band = (tone: Tone) =>
    figure(found[tone], items, ISSUES.filter(issue => issue.tone === tone))
  return { good: found.good, warn: band('warn'), bad: band('bad') }
}

// The lockbox's most urgent tone found, or null when nothing needs doing.
export const alertOf = (audit: Audit): Tone | null => {
  const { bad, warn } = distribution(audit)
  return bad ? 'bad' : warn ? 'warn' : null
}

// Whether every check answered for every password, which "All clear" and any
// word about leaks need: a password never looked up is not clear of them.
export const fullyChecked = (audit: Audit): boolean =>
  answered(audit).length === Object.keys(audit).length &&
  ISSUES.every(({ kind }) => unansweredCount(audit, kind) === 0)

// The lockbox in a word, or null where there is no score to word (see
// `healthScore`). "All clear" only when nothing at all was found and
// every check answered (`fullyChecked`); past that the score's band decides,
// so a lockbox with nothing found but not looked up for leaks is "Strong".
export type Verdict = 'clear' | 'strong' | 'attention' | 'risk'

// "Strong" has a key of its own: the bare one is a password's strength
// (`LEVEL_LABELS`), and a language whose adjectives agree with their noun
// words the two differently.
export const VERDICTS: Record<Verdict, TKey> = {
  clear: 'All clear',
  strong: 'Strong (verdict)',
  attention: 'Needs attention',
  risk: 'At risk'
}

const BY_BAND: Record<Band, Verdict> = { good: 'strong', warn: 'attention', bad: 'risk' }

export const verdictOf = (audit: Audit): Verdict | null => {
  const score = healthScore(audit)
  if (score === null) return null
  const clear = healthyCount(audit) === Object.keys(audit).length && fullyChecked(audit)
  return clear ? 'clear' : BY_BAND[bandOf(score)]
}
