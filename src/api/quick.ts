import { call } from './client'

/**
 * The global shortcut that brings up the quick window, as stored in
 * `settings.json`. `shortcut` is an accelerator in Tauri's spelling —
 * `CmdOrCtrl+Shift+Space` — with the key named by its physical code.
 */
export interface QuickAccess {
  enabled: boolean
  shortcut: string
}

export const DEFAULT_QUICK_SHORTCUT = 'CmdOrCtrl+Shift+Space'

/**
 * Where the shortcut stands with the OS: `off` when the setting is, `on` once
 * registered, `refused` when the OS would not take it (another app holds it,
 * or it does not parse). `wayland`: the session gives apps no global keys, so
 * `on` may still never fire.
 */
export interface ShortcutStatus {
  registration: 'off' | 'on' | 'refused'
  wayland: boolean
}

export const quickShortcutStatus = (): Promise<ShortcutStatus> => call('quick_shortcut_status')

// Desktop only: put the quick window away, focus going back where it came from.
export const quickHide = (): Promise<void> => call('quick_hide')

// Desktop only: hide the quick window and bring the main one forward on item `id`.
export const quickOpenItem = (id: string): Promise<void> => call('quick_open_item', { id })
