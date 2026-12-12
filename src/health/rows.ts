import type { Audit, AuditItem } from '@/api/tools'
import { ISSUES, issuesOf, rankOf, type IssueKind } from './issues'

/**
 * What the Health list shows: every entry with an issue, those with one kind
 * of it, or — on the desktop — the files on this computer that keep a secret
 * in plain text (`files`), which are no entry's.
 */
export type HealthFilter = 'all' | IssueKind | 'files'

/** The least a row needs to be placed: the entry's id, and a title to break ties on. */
interface Titled {
  id: string
  title: string
}

// Whether an entry belongs under a filter: any issue at all for `all`, and
// never under `files`.
export const inFilter = (item: AuditItem | undefined, filter: HealthFilter): boolean => {
  if (filter === 'files') return false
  const kinds = issuesOf(item)
  return filter === 'all' ? kinds.length > 0 : kinds.includes(filter)
}

// How urgent a list of issues is: its worst one's rank, past the end for none.
const severity = (kinds: IssueKind[]) => (kinds.length > 0 ? rankOf(kinds[0]) : ISSUES.length)

/**
 * The entries a filter shows, most urgent first: by the worst issue each has,
 * then by how many it has (more first), then by title. Every entry once,
 * whichever of its issues the filter is about.
 */
export const issueRows = <T extends Titled>(
  entries: readonly T[],
  audit: Audit,
  filter: HealthFilter
): T[] =>
  entries
    .filter(entry => inFilter(audit[entry.id], filter))
    .map(entry => ({ entry, kinds: issuesOf(audit[entry.id]) }))
    .sort(
      (a, b) =>
        severity(a.kinds) - severity(b.kinds) ||
        b.kinds.length - a.kinds.length ||
        a.entry.title.localeCompare(b.entry.title)
    )
    .map(({ entry }) => entry)

/**
 * The reused entries gathered by the password they share (`reuseGroup`): the
 * largest group first, ties by the worst issue among its members, each group
 * in `issueRows` order. An entry the audit flags as reused but gives no group
 * stands alone rather than being guessed into one.
 */
export const reuseClusters = <T extends Titled>(entries: readonly T[], audit: Audit): T[][] => {
  const groups = new Map<number | string, T[]>()
  for (const entry of issueRows(entries, audit, 'reused')) {
    const key = audit[entry.id].reuseGroup ?? entry.id
    const group = groups.get(key)
    if (group) group.push(entry)
    else groups.set(key, [entry])
  }
  // Each group's first member is its most urgent, and the sort is stable, so
  // groups that tie on both keep the order their first members came in.
  const worst = (group: T[]) => severity(issuesOf(audit[group[0].id]))
  return [...groups.values()].sort((a, b) => b.length - a.length || worst(a) - worst(b))
}

/**
 * The other entries that share `id`'s password, in the order its cluster lists
 * them (`reuseClusters`). None for an entry that is not reused, or that the
 * audit gives no group to find the others by.
 */
export const reuseSiblings = <T extends Titled>(
  entries: readonly T[],
  audit: Audit,
  id: string
): T[] => {
  const cluster = reuseClusters(entries, audit).find(group => group.some(entry => entry.id === id))
  return (cluster ?? []).filter(entry => entry.id !== id)
}
