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
 * open one's. Read from Rust the first time a search wants them, then kept
 * until they may no longer be true: dropped with the session (a lock, a
 * switch), when a lockbox comes or goes, when a sync merges into the open one,
 * and after items cross into another lockbox.
 */
export interface AcrossState {
  /** `null` until read, and again once dropped. */
  entries: LockboxEntry[] | null
}

export const useAcross = create<AcrossState>()(() => ({ entries: null }))

// Bumped by every drop, so a read still out when one happens lands nowhere.
let reads = 0
let reading = false

/**
 * Read the other lockboxes' rows, unless they are held or on their way. A
 * failed read holds none, so search goes on without them until the next drop.
 */
export const loadOtherLockboxes = () => {
  if (reading || useAcross.getState().entries !== null) return
  const read = reads
  reading = true
  const land = (entries: LockboxEntry[]) => {
    if (read !== reads) return
    reading = false
    useAcross.setState({ entries })
  }
  otherLockboxEntries().then(land, () => land([]))
}

// Whatever is held, and whatever a read still out would bring, is let go.
// Says whether a read was out.
const letGo = (): boolean => {
  const waited = reading
  reads++
  reading = false
  if (useAcross.getState().entries !== null) useAcross.setState({ entries: null })
  return waited
}

/**
 * Let go of what is held of the other lockboxes: it may no longer be true. A
 * read that was still out is for a search that is waiting on it, and its
 * answer is no longer taken, so it is asked again: holding nothing before and
 * after, the store does not change, and nothing else would ask.
 */
export const dropOtherLockboxes = () => {
  if (letGo()) loadOtherLockboxes()
}

/** The session ended: nothing is held, and nothing is read for it again. */
export const forgetOtherLockboxes = () => void letGo()

export type TransferMode = 'move' | 'copy'

/**
 * Move or copy items of the open lockbox into lockbox `workspaceId`. Rust
 * starts the other lockbox's sync itself. A move changed the open one too: the
 * moved items leave the list, and its sync is scheduled as after any write.
 * Resolves with what became of each item, for the caller to tell — or `null`
 * once the session that asked is gone, with nothing left to tell it.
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
  // An item now in both lockboxes was written to the other one too: only its
  // removal here failed.
  if (crossed || report.failed.some(failure => failure.inBoth)) {
    dropOtherLockboxes()
    // The other lockbox's item count, as its tile in the pickers says it.
    void refreshApp()
  }
  return report
}
