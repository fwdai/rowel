import type { AuditItem } from '@/api/tools'
import type { EntryMeta } from '@/api/types'
import type { Issue } from '@/health/issues'

/** What a line's own words are drawn from: the issue, the entry and what the audit has on it. */
export interface DetailProps {
  issue: Issue
  entry: EntryMeta
  item: AuditItem
}
