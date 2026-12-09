import { isPC, isWindows } from './platform'

/**
 * A global shortcut as Rust registers it (`quick.rs`): Tauri's accelerator
 * spelling, modifiers then one key, the key named by its physical code
 * (`CmdOrCtrl+Shift+Space`, `Alt+KeyK`). The platform's own command key — ⌘
 * on a Mac, Ctrl on a PC — is written `CmdOrCtrl`, so a stored shortcut means
 * the same chord on either.
 */

/** The modifiers held with a key. */
export interface Held {
  meta: boolean
  ctrl: boolean
  alt: boolean
  shift: boolean
}

export const heldOf = (event: Pick<KeyboardEvent, 'metaKey' | 'ctrlKey' | 'altKey' | 'shiftKey'>): Held => ({
  meta: event.metaKey,
  ctrl: event.ctrlKey,
  alt: event.altKey,
  shift: event.shiftKey
})

/**
 * Whether a chord can be global at all: it needs a modifier other than Shift,
 * or it would take a key out of every app's typing.
 */
export const isGlobalChord = (held: Held): boolean => held.meta || held.ctrl || held.alt

export const acceleratorOf = (code: string, held: Held): string => {
  const command = isPC ? held.ctrl : held.meta
  const other = isPC ? held.meta : held.ctrl
  return [
    command && 'CmdOrCtrl',
    other && (isPC ? 'Super' : 'Ctrl'),
    held.alt && 'Alt',
    held.shift && 'Shift',
    code
  ]
    .filter(Boolean)
    .join('+')
}

// What each modifier spelling reads as on a hint, and where a Mac puts it: the
// system's own order is ⌃⌥⇧⌘.
const MAC: Record<string, [string, number]> = {
  ctrl: ['⌃', 0],
  control: ['⌃', 0],
  alt: ['⌥', 1],
  option: ['⌥', 1],
  shift: ['⇧', 2],
  cmdorctrl: ['⌘', 3],
  commandorcontrol: ['⌘', 3],
  cmd: ['⌘', 3],
  command: ['⌘', 3],
  super: ['⌘', 3]
}

// The OS key is named as the platform names it: Win on Windows, Super on Linux.
const pc = (): Record<string, [string, number]> => {
  const os = isWindows ? 'Win' : 'Super'
  return {
    cmdorctrl: ['Ctrl', 0],
    commandorcontrol: ['Ctrl', 0],
    ctrl: ['Ctrl', 0],
    control: ['Ctrl', 0],
    cmd: [os, 1],
    command: [os, 1],
    super: [os, 1],
    alt: ['Alt', 2],
    option: ['Alt', 2],
    shift: ['Shift', 3]
  }
}

const ARROWS: Record<string, string> = {
  ArrowUp: '↑',
  ArrowDown: '↓',
  ArrowLeft: '←',
  ArrowRight: '→'
}

const keyLabel = (code: string): string =>
  ARROWS[code] ?? code.replace(/^(Key|Digit|Numpad)(?=.)/, '')

/** How an accelerator is written on a hint: `⇧⌘Space` on a Mac, `Ctrl+Shift+Space` on a PC. */
export const acceleratorHint = (accelerator: string): string => {
  const parts = accelerator.split('+')
  const key = parts.pop() ?? ''
  const table = isPC ? pc() : MAC
  const modifiers = parts
    .map(part => table[part.toLowerCase()] ?? [part, 9])
    .sort((a, b) => a[1] - b[1])
    .map(([label]) => label)
  return isPC ? [...modifiers, keyLabel(key)].join('+') : modifiers.join('') + keyLabel(key)
}
