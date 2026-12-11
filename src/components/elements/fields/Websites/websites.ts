import type { Website } from '@/api/types'
import type { EntryDraft } from '@/kinds/draft'

// The list side of a login's websites: reading the two draft keys as rows,
// and writing rows back as the two keys. Kept out of the component files so
// the editor's save path can import it without pulling a component in.

/** Which pages a website is filled on; `site` is every website's unless set. */
export type Rule = 'site' | 'exact' | 'never'

export const DEFAULT_RULE: Rule = 'site'

// A draft list is not necessarily websites — a login also carries tags and
// passkeys — so the key is narrowed rather than trusted. `url` is the member
// every website has and neither of the others does.
const isWebsite = (value: unknown): value is Website =>
  typeof value === 'object' && value !== null && 'url' in value

/**
 * A login's websites as the rows the list draws, first one first: its
 * `websites`, the first URL read from `website` (which the core keeps where
 * the two disagree), or else `website` alone under the default rule. Never
 * empty: a login with no website is one blank row, which reading leaves out.
 */
export const websitesOf = (draft: EntryDraft): Website[] => {
  const primary = typeof draft.website === 'string' ? draft.website : ''
  const list = Array.isArray(draft.websites) ? draft.websites.filter(isWebsite) : []
  if (list.length === 0) return [{ url: primary, match: DEFAULT_RULE }]
  return list.map((website, index) => (index === 0 ? { ...website, url: primary } : website))
}

/**
 * Whether rows say nothing `website` does not say alone: at most one, under
 * the default rule, carrying no key a newer build wrote. Such a login keeps
 * no list, so its payload stays what it was before there were lists.
 */
export const isPlain = (rows: Website[]): boolean =>
  rows.length <= 1 &&
  rows.every(
    row =>
      row.match === DEFAULT_RULE &&
      Object.keys(row).every(key => key === 'url' || key === 'match')
  )

/** Whether the draft carries a list, even an emptied one. */
export const hasList = (draft: EntryDraft): boolean => Array.isArray(draft.websites)

/**
 * What a save sends: the rows with a URL, the first one's as `website`, and
 * `websites` only when they say more than `website` does — so a login that
 * never had a list stays without one, and a row left blank never reaches the
 * vault.
 */
export const pruneWebsites = (draft: EntryDraft): EntryDraft => {
  if (!hasList(draft)) return draft
  const rows = websitesOf(draft).filter(row => row.url.trim() !== '')
  const next: EntryDraft = { ...draft, website: rows[0]?.url ?? '' }
  if (isPlain(rows)) delete next.websites
  else next.websites = rows
  return next
}
