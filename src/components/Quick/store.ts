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
   * Somebody asked for the window, by the shortcut or the tray, and nothing
   * has ended that since: it was not put away, and the vault did not lock
   * under it. The one state the lock screen asks for biometrics in by itself.
   * Being mounted is not it (the webview is loaded in a hidden window at the
   * app's launch and stays loaded between presses), and neither is being
   * seen: a vault that locks under an open window was sealed on purpose, and
   * a prompt then would have a face that is still there open it again.
   */
  invited: boolean
  /**
   * What is held was read since the window was last put up: these rows, or
   * that the vault is locked. Until that read lands the rows are whatever the
   * last showing left, which the main window may have edited, archived or
   * reordered since — not offered, and not acted on — and no rows may only
   * mean none were read yet, which is no reason to ask anyone to unlock.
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
  invited: false,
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
 * A read that fails any other way says nothing about the rows held, so they
 * stay as they were — not fresh, and not offered — until the window is put up
 * again and a read lands.
 */
export const readList = (): Promise<void> => {
  const read = ++reads
  return listEntries()
    .then(({ entries, session }) => {
      if (read === reads && live(session)) useQuick.setState({ entries, fresh: true })
    })
    .catch((error: unknown) => {
      if (read === reads && errorKind(error) === 'locked')
        useQuick.setState({ entries: null, fresh: true })
    })
}

/**
 * The window was put up: start over, and catch up on what changed while it was
 * away — the rows, and the settings and gate the main window may have moved
 * (a theme, a language, a biometric enrollment).
 */
export const quickShown = () => {
  useQuick.setState(state => ({ shown: state.shown + 1, invited: true, fresh: false }))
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
  useQuick.setState({ entries: null, invited: false, fresh: true })
}

/** A sync brought in rows; only an open window's list takes them. */
export const quickMerged = (entries: EntryMeta[]) => {
  if (useQuick.getState().entries) useQuick.setState({ entries })
}

/** The window was put away, by this webview or by Rust (its blur says so). */
export const quickAway = () => useQuick.setState({ invited: false })

export const setUnlocking = (unlocking: boolean) => useQuick.setState({ unlocking })
