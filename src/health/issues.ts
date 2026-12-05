import type { ParseKeys } from 'i18next'
import type { AuditItem } from '@/api/tools'
import type { TKey } from '@/i18n'

export type IssueKind = 'breached' | 'reused' | 'weak' | 'unsecured'

export type Tone = 'bad' | 'warn'

export interface Issue {
  kind: IssueKind
  tone: Tone
  has: (item: AuditItem) => boolean
  /**
   * The check behind the issue has no answer for this password: it was not
   * asked, or could not get one. Absent where the check always answers. Where
   * it has none, not having the issue is not the same as being clear of it
   * (see `issueCounts`).
   */
  unanswered?: (item: AuditItem) => boolean
  /** The issue as a heading or a filter ("Breached"); the bare kind is its row badge. */
  title: TKey
  /** What the issue means for the account and what to do about it. */
  explanation: TKey
  /**
   * What the issue says in one item's own banner, where it is about this
   * password: how often it leaked (`count`), which other items hold it
   * (`items`). The explanation, where there is nothing more to say. A key
   * `t()` takes rather than a `TKey`, so it can be a plural.
   */
  itemText?: ParseKeys
  /**
   * What mends it: a new password, or — where the password is not what is
   * wrong — an edit of the item. The item's banner offers the one its issues
   * call for.
   */
  fix: 'password' | 'edit'
}

// What the audit can find wrong with a password, most urgent first: a breached
// one is already in attackers' word lists, a reused one falls with whichever
// site leaks it, a weak one still has to be guessed, and one sent over plain
// http needs someone on the network path to read it. Each kind doubles as
// its i18n key. Severity, order, tone and the words for each are defined here
// and nowhere else.
export const ISSUES: readonly Issue[] = [
  {
    kind: 'breached',
    tone: 'bad',
    has: item => item.breached,
    // Off, or the lookup failed: the audit gives no count either way.
    unanswered: item => item.breachCount === undefined,
    title: 'Breached',
    explanation:
      'This exact password appears in known data leaks. That doesn’t mean this account was hacked, but attackers try leaked passwords first. Change it now.',
    itemText:
      'This password has appeared in data leaks {{count, number}} times. Attackers try leaked passwords first — change it now.',
    fix: 'password'
  },
  {
    kind: 'reused',
    tone: 'warn',
    has: item => item.isRepeating,
    title: 'Reused',
    explanation:
      'The same password protects more than one account. If one site leaks it, the others open with it. Give each account its own.',
    itemText: 'Also the password for {{items}}.',
    fix: 'password'
  },
  {
    kind: 'weak',
    tone: 'warn',
    has: item => item.isWeak,
    title: 'Weak',
    explanation: 'Short or predictable enough for software to guess. Replace it with a generated one.',
    fix: 'password'
  },
  {
    kind: 'unsecured',
    tone: 'warn',
    has: item => !!item.unsecured,
    title: 'Unsecured',
    explanation:
      'The website address starts with http://, so the password travels unencrypted and anyone on the network can read it. Change the address to https:// if the site supports it.',
    fix: 'edit'
  }
]

export const issueOf = (kind: IssueKind): Issue => ISSUES.find(issue => issue.kind === kind)!

// Where a kind stands in ISSUES: 0 is the most urgent.
export const rankOf = (kind: IssueKind): number => ISSUES.indexOf(issueOf(kind))

// One entry's issues, most urgent first; none for an entry the audit skipped.
export const issuesOf = (item?: AuditItem): IssueKind[] =>
  item ? ISSUES.filter(issue => issue.has(item)).map(issue => issue.kind) : []

export const worstIssue = (item?: AuditItem): IssueKind | null => issuesOf(item)[0] ?? null

export const toneOf = (kind: IssueKind): Tone => issueOf(kind).tone
