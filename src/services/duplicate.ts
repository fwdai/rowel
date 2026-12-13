import type { EntryMeta } from '@/api/types'
import { t } from '@/i18n'
import { duplicateEntry, showNotice, useVault } from '@/store'

/**
 * What a copy of an item is called, the way the Finder names a copied file:
 * "Bank copy", then "Bank copy 2", "Bank copy 3" while the name is taken in
 * the lockbox.
 */
export const copyTitle = (title: string, taken: ReadonlySet<string>): string => {
  const first = t('{{title}} copy', { title })
  if (!taken.has(first)) return first
  for (let number = 2; ; number++) {
    const next = t('{{title}} copy {{number}}', { title, number })
    if (!taken.has(next)) return next
  }
}

/**
 * "Duplicate", from an item's More menu: a copy beside it, opened for
 * editing. One that could not be made says so.
 */
export const duplicate = async (entry: EntryMeta) => {
  const taken = new Set(useVault.getState().items.map(item => item.title))
  try {
    await duplicateEntry(entry.id, copyTitle(entry.title, taken))
  } catch {
    showNotice(t('Could not duplicate. Please try again.'))
  }
}
