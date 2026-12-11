import type { EntryMeta } from '@/api/types'
import type { TKey } from '@/i18n'
import { revealEntry } from '@/api/vault'
import { isOpenableUrl, openLink } from '@/api/openLink'
import { quickOpenItem } from '@/api/quick'
import { completeEntry, kindOf } from '@/kinds'
import { copyOffers, copyValue, type EntryValue } from '@/services/entries'
import { normalizeUrl } from '@/components/elements/fields/formats'

/** Something the quick window can do with an item. Labels are untranslated. */
export type QuickAction =
  | { id: string; type: 'copy'; value: EntryValue; label: TKey }
  | { id: 'website'; type: 'website'; label: TKey }
  | { id: 'open'; type: 'open'; label: TKey }

/** ⏎ on an item: its kind's one secret worth a shortcut, as the list's ⌘C. */
export const primaryAction = (entry: EntryMeta): QuickAction => ({
  id: 'copy-secret',
  type: 'copy',
  value: 'secret',
  label: kindOf(entry.type).primaryActionLabel
})

/**
 * Everything the item's kind has, for → / Tab: the primary copy first, then
 * the kind's other copies (the address is opened rather than copied), the site,
 * and the item in the main window.
 */
export const actionsFor = (entry: EntryMeta): QuickAction[] => [
  primaryAction(entry),
  ...copyOffers(entry.type)
    .filter(offer => offer.value !== 'secret' && offer.value !== 'url')
    .map(
      (offer): QuickAction => ({
        id: `copy-${offer.value}`,
        type: 'copy',
        value: offer.value,
        label: offer.label
      })
    ),
  ...(kindOf(entry.type).url && entry.urlHost
    ? [{ id: 'website', type: 'website', label: 'Open website' } as const]
    : []),
  { id: 'open', type: 'open', label: 'Open in {{appName}}' }
]

/**
 * What became of an action: a value on the clipboard, a copy with nothing to
 * copy (a login saved without a password), or the window's work done some
 * other way (a page opened, the main window brought forward).
 */
export type Outcome = 'copied' | 'empty' | 'done'

// The item's address as its kind keeps it, revealed for the one press: the
// list only knows the host.
const websiteOf = (entry: EntryMeta): Promise<string> =>
  revealEntry(entry.id)
    .then(revealed => normalizeUrl(kindOf(entry.type).url?.(completeEntry(revealed)) ?? ''))
    .catch(() => '')

/**
 * Do `action` on `entry`. A copy stays put whatever "Hide Rowel after copying"
 * says — that hides the main window, and this one goes on its own — and keeps
 * the clipboard's auto-clear.
 */
export const runAction = async (entry: EntryMeta, action: QuickAction): Promise<Outcome> => {
  switch (action.type) {
    case 'copy':
      return (await copyValue(entry, action.value, { stay: true })) ? 'copied' : 'empty'
    case 'website': {
      const url = await websiteOf(entry)
      if (isOpenableUrl(url)) openLink(url)
      return 'done'
    }
    case 'open':
      await quickOpenItem(entry.id).catch(() => {})
      return 'done'
  }
}
