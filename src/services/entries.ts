import Fuse from 'fuse.js'
import type { Entry, EntryMeta, EntryType } from '@/api/types'
import { generateOtp } from '@/api/tools'
import { revealEntry } from '@/api/vault'
import { completeEntry, kindOf } from '@/kinds'
import type { TKey } from '@/i18n'
import type { Shortcut } from '@/lib/shortcuts'
import { flashCopied } from '@/store'
import { copy, type CopyOptions } from './copy'

/** What a copy shortcut can lift off an entry without opening it. */
export type EntryValue = 'secret' | 'username' | 'otp' | 'secretOtp' | 'url'

// The seed is never what gets pasted: the backend cuts the current code from it.
const otpCode = (entry: Entry): string | Promise<string> => {
  const secret = kindOf(entry.type).otpSecret?.(entry)
  return secret ? generateOtp(secret).then(otp => otp.code) : ''
}

const VALUES: Record<EntryValue, (entry: Entry) => string | Promise<string>> = {
  secret: entry => kindOf(entry.type).primarySecret(entry),
  username: entry => kindOf(entry.type).username?.(entry) ?? '',
  url: entry => kindOf(entry.type).url?.(entry) ?? '',
  otp: otpCode,
  // The secret with the current code on its end, as one string: what a sign-in
  // with a single field for both takes (an OpenVPN client, a RADIUS login).
  // Nothing unless the entry has both, as half of it signs nobody in.
  secretOtp: async entry => {
    const secret = kindOf(entry.type).primarySecret(entry)
    const code = secret && (await otpCode(entry))
    return code ? secret + code : ''
  }
}

// Decrypts just this entry (secrets never live in the list metadata) and puts
// one of its values on the clipboard, with the usual auto-clear timeout. Backs
// the list's copy chords, which have no control on screen to flash a check on,
// so the app-level pill is their confirmation. An entry without the value, or
// one that will not reveal (a tombstone), copies nothing. Resolves to whether
// the value reached the clipboard.
export const copyValue = (
  entry: EntryMeta,
  value: EntryValue,
  options?: CopyOptions
): Promise<boolean> =>
  revealEntry(entry.id)
    .then(revealed => VALUES[value](completeEntry(revealed)))
    .then(text => {
      if (!text) return false
      const copied = copy(text, options)
      flashCopied()
      return copied.then(() => true)
    })
    .catch(() => false)

/** A copy an entry's kind offers: the value, its label, and the list chord that runs it. */
export interface CopyOffer {
  value: EntryValue
  label: TKey
  key: Shortcut
}

// The copies a kind has a value for, in the order the palette lists them: the
// login name, the kind's own secret, the code and the secret with the code,
// the address.
export const copyOffers = (type: EntryType): CopyOffer[] => {
  const kind = kindOf(type)
  const offers: (CopyOffer & { has: boolean })[] = [
    { value: 'username', label: 'Copy username', key: 'copyUsername', has: !!kind.username },
    { value: 'secret', label: kind.primaryActionLabel, key: 'copySecret', has: true },
    { value: 'otp', label: 'Copy one-time code', key: 'copyOtp', has: !!kind.otpSecret },
    {
      value: 'secretOtp',
      label: 'Copy password and one-time code',
      key: 'copySecretOtp',
      has: !!kind.otpSecret
    },
    { value: 'url', label: 'Copy URL', key: 'copyUrl', has: !!kind.url }
  ]
  return offers.filter(offer => offer.has).map(({ value, label, key }) => ({ value, label, key }))
}

/** The one secret worth a shortcut for the entry's kind — the list search's ⌘⏎. */
export const copySecret = (entry: EntryMeta): Promise<boolean> => copyValue(entry, 'secret')

interface FilterOptions {
  // null means every kind — the "All Items" view.
  type: EntryType | null
  // null means every tag. Tags compose with the kind filter rather than
  // replacing it, so both are applied in the one pass below.
  tag: string | null
  query: string
}

// Fields a query is matched against. Only list metadata is available here
// (secret fields like passwords/notes live in the encrypted payload); the site
// host stands in for the website.
const SEARCH_KEYS = ['title', 'urlHost', 'username', 'tags']

// The rows the kind and tag filters leave. Unordered: the list's own sort
// (recency or A–Z) is applied downstream, so ordering here would only be thrown
// away.
export const scopeEntries = <T extends EntryMeta>(
  entries: T[],
  scope: Omit<FilterOptions, 'query'>
): T[] => entries.filter(entry => matchType(entry, scope.type) && matchTag(entry, scope.tag))

export type SearchIndex<T extends EntryMeta = EntryMeta> = Fuse<T>

// Fuzzy rank across the searchable metadata (typo-tolerant, relevance-ordered).
// Building the index walks every row, so a caller that searches the same rows
// repeatedly (the list, keystroke by keystroke) builds it once and keeps it.
export const searchIndex = <T extends EntryMeta>(entries: T[]): SearchIndex<T> =>
  new Fuse(entries, { keys: SEARCH_KEYS, threshold: 0.4, ignoreLocation: true })

export const searchEntries = <T extends EntryMeta>(index: SearchIndex<T>, query: string): T[] =>
  index.search(query).map(result => result.item)

export const filterEntries = (entries: EntryMeta[], options: FilterOptions): EntryMeta[] => {
  const scoped = scopeEntries(entries, options)
  const query = options.query.trim()
  if (query === '') return scoped
  return searchEntries(searchIndex(scoped), query)
}

const matchType = (entry: EntryMeta, type: EntryType | null) => !type || entry.type === type

// Exact, case-sensitive: a tag is picked off a list of the tags that exist, not
// typed, so there is nothing to be lenient about.
const matchTag = (entry: EntryMeta, tag: string | null) => !tag || entry.tags.includes(tag)
