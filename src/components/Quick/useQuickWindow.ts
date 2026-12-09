import { useEffect } from 'react'
import type { UnlistenFn } from '@tauri-apps/api/event'
import { on, EVENTS } from '@/api/events'
import { quickHide } from '@/api/quick'
import { QUICK_WINDOW } from '@/lib/windows'
import {
  enterQuick,
  quickAway,
  quickLocked,
  quickMerged,
  quickShown,
  readList,
  useQuick
} from './store'

const hide = () => {
  quickAway()
  void quickHide().catch(() => {})
}

/**
 * What the quick window hears and how it goes away. Its own events and the
 * vault's, each read into this window's store: no state crosses from the main
 * window except through Rust. Esc from anywhere in it, or focus going to
 * another window, puts it away — except while an unlock is out, when a
 * biometric prompt may be what took focus.
 */
export function useQuickWindow() {
  useEffect(() => {
    const pending: Promise<UnlistenFn>[] = [
      on(EVENTS.quickShown, quickShown),
      on(EVENTS.vaultLocked, ({ epoch }) => quickLocked(epoch)),
      // Opened from the main window while this one was waiting on a password.
      // An unlock asked for here enters through its own answer (`Unlock`).
      on(EVENTS.vaultUnlocked, ({ window, ...unlocked }) => {
        if (window !== QUICK_WINDOW) void enterQuick(unlocked)
      }),
      on(EVENTS.vaultMerged, ({ entries }) => quickMerged(entries))
    ]
    // A press of the shortcut that came before this listened.
    void readList()

    // Bubbling, so a view with something of its own to close on Esc (an
    // item's actions) handles it first and says so.
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented) hide()
    }
    const onBlur = () => {
      if (!useQuick.getState().unlocking) hide()
    }
    window.addEventListener('keydown', onKeyDown)
    window.addEventListener('blur', onBlur)
    return () => {
      window.removeEventListener('keydown', onKeyDown)
      window.removeEventListener('blur', onBlur)
      pending.forEach(p => p.then(unlisten => unlisten()).catch(() => {}))
    }
  }, [])
}
