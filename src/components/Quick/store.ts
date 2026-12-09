import { create } from 'zustand'
import type { EntryMeta, UnlockResult } from '@/api/types'
import { listEntries } from '@/api/vault'
import { errorKind } from '@/api/errors'
import { changeLocale, getLocale } from '@/i18n'
import { clearSession, lockHeard, refreshApp, useApp } from '@/store'

/**
 * The quick window's own state. It lives in its own webview, so nothing here
 * is shared with the main window: what it shows is read from Rust each time it
 * is put up, and dropped on every lock.
 */
interface QuickState {
  /** The open lockbox's rows, list metadata only; null while it is locked. */
  entries: EntryMeta[] | null
  /** Counts the times the window was put up, so each starts on a fresh search. */
  shown: number
  /**
   * The window is up: put up and not put away since. The webview is loaded
   * while the window is still hidden, at the app's launch, and stays loaded
   * between presses, so being mounted says nothing about being seen. A
   * biometric prompt is only ever asked for from a window that is up.
   */
  up: boolean
  /**
   * The rows are the ones read since the window was last put up. Until that
   * read lands they are whatever the last showing left, which the main window
   * may have edited, archived or reordered since: not offered, and not acted on.
   */
  fresh: boolean
  /**
   * An unlock is being verified or is landing. A biometric prompt takes focus
   * from the window while it is up, which is not the user leaving.
   */
  unlocking: boolean
}

export const useQuick = create<QuickState>()(() => ({
  entries: null,
  shown: 0,
  up: false,
  fresh: false,
  unlocking: false
}))

// A session a lock has since ended is refused, as `enterMain` refuses it: its
// answer can land after the lock's event.
const live = (session: number) => session >= useApp.getState().lockedAt

/** An unlock's answer, from this window's own unlock or another window's. */
export const enterQuick = async (result: UnlockResult): Promise<boolean> => {
  if (!live(result.session)) return false
  useQuick.setState({ entries: result.entries, fresh: true })
  return true
}

// Counts the reads asked for, so that of two out at once only the later one's
// answer is taken.
let reads = 0

/**
 * Read the open lockbox's rows; a vault that is locked leaves the unlock up.
 * Whatever comes of it, the rows held afterwards are as fresh as they can be
 * made, so a read that failed does not leave the window without any.
 */
export const readList = (): Promise<void> => {
  const read = ++reads
  return listEntries()
    .then(({ entries, session }) => {
      if (read === reads && live(session)) useQuick.setState({ entries, fresh: true })
    })
    .catch((error: unknown) => {
      if (read !== reads) return
      useQuick.setState(errorKind(error) === 'locked' ? { entries: null } : { fresh: true })
    })
}

/**
 * The window was put up: start over, and catch up on what changed while it was
 * away — the rows, and the settings and gate the main window may have moved
 * (a theme, a language, a biometric enrollment).
 */
export const quickShown = () => {
  useQuick.setState(state => ({ shown: state.shown + 1, up: true, fresh: false }))
  void readList()
  void refreshApp().then(status => {
    // Only a language picked in Settings: one that follows the system is the
    // one this window started in.
    if (status?.settings.locale && status.locale !== getLocale())
      void changeLocale(status.locale).catch(() => {})
  })
}

/** A lock, whoever asked for it: nothing of the session stays in this window. */
export const quickLocked = (epoch: number) => {
  lockHeard(epoch)
  clearSession()
  useQuick.setState({ entries: null })
}

/** A sync brought in rows; only an open window's list takes them. */
export const quickMerged = (entries: EntryMeta[]) => {
  if (useQuick.getState().entries) useQuick.setState({ entries })
}

/** The window was put away, by this webview or by Rust (its blur says so). */
export const quickAway = () => useQuick.setState({ up: false })

export const setUnlocking = (unlocking: boolean) => useQuick.setState({ unlocking })
