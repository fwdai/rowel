import { create } from 'zustand'
import {
  entriesCopy,
  entriesMove,
  otherLockboxEntries,
  type LockboxEntry,
  type TransferReport
} from '@/api/across'
import { refreshApp, scheduleSync, useApp } from './app'
import { setEntries, useVault } from './vault'

/**
 * The rows of the lockboxes that are not open, for search to list under the
 * open one's. Read from Rust when a search wants them, then kept until they
 * may no longer be true: dropped with the session (a lock, a switch), when a
 * lockbox comes or goes, and when Rust says another lockbox's items changed
 * (`workspaces:items`).
 */
export interface AcrossState {
  /** `null` until read, and again once dropped. */
  entries: LockboxEntry[] | null
  /**
   * How many times what was held has been dropped. A search still open asks
   * again when it moves (`useOtherMatches`), whether or not anything was held.
   */
  drops: number
}

export const useAcross = create<AcrossState>()(() => ({ entries: null, drops: 0 }))

let reading = false

/**
 * Read the other lockboxes' rows, unless they are held or on their way. An
 * answer to a read that was dropped meanwhile is not taken. Nor is a failure
 * kept as an answer: Rust turns a read away while a sync holds the lockboxes,
 * and a search that showed none for it would be saying they hold no match.
 * Nothing is held, and the search asks again.
 */
export const loadOtherLockboxes = () => {
  const { entries, drops } = useAcross.getState()
  if (reading || entries !== null) return
  reading = true
  const settle = (read: LockboxEntry[] | null) => {
    if (useAcross.getState().drops !== drops) return
    reading = false
    if (read) useAcross.setState({ entries: read })
  }
  otherLockboxEntries().then(settle, () => settle(null))
}

/**
 * Let go of what is held of the other lockboxes, and of a read still out: it
 * may no longer be true.
 */
export const dropOtherLockboxes = () => {
  reading = false
  useAcross.setState(state => ({ entries: null, drops: state.drops + 1 }))
}

export type TransferMode = 'move' | 'copy'

/**
 * Move or copy items of the open lockbox into lockbox `workspaceId`. Rust
 * starts the other lockbox's sync itself, and says that its items changed
 * (`workspaces:items`); its size is on the probe, read again here. A move
 * changed the open one too: the moved items leave the list, and its sync is
 * scheduled as after any write. Resolves with what became of each item, for
 * the caller to tell — or `null` once the session that asked is gone, with
 * nothing left to tell it.
 */
export const transferEntries = async (
  mode: TransferMode,
  ids: string[],
  workspaceId: string
): Promise<TransferReport | null> => {
  const session = useApp.getState().locks
  const report = await (mode === 'move' ? entriesMove : entriesCopy)(ids, workspaceId)
  if (useApp.getState().locks !== session) return null
  const crossed = report.done.length > 0
  if (crossed && mode === 'move') {
    const gone = new Set(report.done)
    setEntries(useVault.getState().items.filter(entry => !gone.has(entry.id)))
    scheduleSync()
  }
  if (crossed || report.failed.some(failure => failure.inBoth)) void refreshApp()
  return report
}
