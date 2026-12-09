import { call } from './client'
import type { Entry, EntryMeta } from './types'

/**
 * A past version of an item, as its history lists it: which one, and when the
 * write that replaced it landed on this device. Nothing it held comes with it.
 */
export interface EntryVersion {
  id: number
  replacedAt: string // RFC3339
}

/** An item's past versions on this device, newest first. */
export const listEntryVersions = (id: string): Promise<EntryVersion[]> =>
  call('list_entry_versions', { id })

/** One past version, unsealed and redacted as a reveal is. */
export const revealEntryVersion = (id: string, version: number): Promise<Entry> =>
  call('reveal_entry_version', { id, version })

/** Save a past version as the item; what it held becomes a past version. */
export const restoreEntryVersion = (id: string, version: number): Promise<EntryMeta> =>
  call('restore_entry_version', { id, version })
