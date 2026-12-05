import type { AuditItem } from '@/api/tools'

export type IssueKind = 'breached' | 'reused' | 'weak'

export type Tone = 'bad' | 'warn'

export interface Issue {
  kind: IssueKind
  tone: Tone
  has: (item: AuditItem) => boolean
}

// What the audit can find wrong with a password, most urgent first: a breached
// one is already in attackers' word lists, a reused one falls with whichever
// site leaks it, and a weak one still has to be guessed. Each kind doubles as
// its i18n key. Severity, order and tone are defined here and nowhere else.
export const ISSUES: readonly Issue[] = [
  { kind: 'breached', tone: 'bad', has: item => item.breached },
  { kind: 'reused', tone: 'warn', has: item => item.isRepeating },
  { kind: 'weak', tone: 'warn', has: item => item.isWeak }
]

// One entry's issues, most urgent first; none for an entry the audit skipped.
export const issuesOf = (item?: AuditItem): IssueKind[] =>
  item ? ISSUES.filter(issue => issue.has(item)).map(issue => issue.kind) : []

export const worstIssue = (item?: AuditItem): IssueKind | null => issuesOf(item)[0] ?? null

export const toneOf = (kind: IssueKind): Tone => ISSUES.find(issue => issue.kind === kind)!.tone
