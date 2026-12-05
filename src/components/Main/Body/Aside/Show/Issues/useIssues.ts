import type { AuditItem } from '@/api/tools'
import type { EntryMeta } from '@/api/types'
import { useVault } from '@/store'
import { issuesOf, type IssueKind } from '@/health/issues'

/**
 * What the audit on screen found wrong with one entry's password, most urgent
 * first — or nothing to say. Read off the metadata and the audit alone, so the
 * banner is there before the reveal lands.
 *
 * A plain read: the store keeps the audit to the versions of the rows on
 * screen (see "the audit" in `store/vault`), so a password just rewritten has
 * no result until its own audit lands, and says nothing until then. Nothing
 * for a tombstone either: the audit covers live rows only.
 */
export const useIssues = (entry: EntryMeta): { item?: AuditItem; kinds: IssueKind[] } => {
  const item = useVault(state => state.audit?.[entry.id])
  if (entry.deletedAt) return { kinds: [] }
  return { item, kinds: issuesOf(item) }
}
