import { call } from './client'
import type { BackendError } from './errors'
import type { EntryMeta } from './types'

/**
 * Items across lockboxes. The open lockbox is the only one whose items are
 * revealed; another is reached here for its list rows, and for items moved or
 * copied into it — unsealed and sealed again in Rust, never in the webview.
 */

/** A row of another lockbox's list, and the lockbox it is in. */
export interface LockboxEntry extends EntryMeta {
  workspaceId: string
}

/**
 * The live rows of every lockbox but the open one that this session holds a
 * key for. A lockbox that does not open with it (on a password of its own,
 * never unlocked here) is left out. List metadata only, as the open one's
 * rows are.
 */
export const otherLockboxEntries = (): Promise<LockboxEntry[]> => call('other_lockbox_entries')

export interface TransferFailure {
  /** The item's id in the open lockbox. */
  id: string
  /** A move that reached the other lockbox and could not leave this one. */
  inBoth: boolean
  error: BackendError
}

/** A move or a copy, item by item: `done` by their ids in the open lockbox. */
export interface TransferReport {
  done: string[]
  failed: TransferFailure[]
}

/**
 * Move items of the open lockbox into lockbox `workspaceId`. Each lands whole —
 * fields, history, passkeys, files — and is then removed here for good, not
 * archived. Org lockboxes are refused on either side.
 */
export const entriesMove = (ids: string[], workspaceId: string): Promise<TransferReport> =>
  call('entries_move', { ids, workspaceId })

/** Copy items of the open lockbox into lockbox `workspaceId`, as new items. */
export const entriesCopy = (ids: string[], workspaceId: string): Promise<TransferReport> =>
  call('entries_copy', { ids, workspaceId })
