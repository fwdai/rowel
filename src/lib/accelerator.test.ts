import { describe, it, expect } from 'vitest'
import { acceleratorHint, acceleratorOf, isGlobalChord } from './accelerator'

// A plain vitest run is the Apple build (see `platform.ts`).
const held = (over: Partial<Record<'meta' | 'ctrl' | 'alt' | 'shift', boolean>> = {}) => ({
  meta: false,
  ctrl: false,
  alt: false,
  shift: false,
  ...over
})

describe('acceleratorOf', () => {
  it('writes ⌘ as CmdOrCtrl, so the default reads back as itself', () => {
    expect(acceleratorOf('Space', held({ meta: true, shift: true }))).toBe('CmdOrCtrl+Shift+Space')
  })

  it('keeps every modifier held, in Tauri’s order, and the key by its code', () => {
    expect(acceleratorOf('KeyK', held({ ctrl: true, alt: true, shift: true }))).toBe(
      'Ctrl+Alt+Shift+KeyK'
    )
  })
})

describe('isGlobalChord', () => {
  it('wants a modifier besides Shift, or it would take a key from every app', () => {
    expect(isGlobalChord(held({ shift: true }))).toBe(false)
    expect(isGlobalChord(held())).toBe(false)
    expect(isGlobalChord(held({ alt: true }))).toBe(true)
    expect(isGlobalChord(held({ meta: true }))).toBe(true)
  })
})

describe('acceleratorHint', () => {
  it('writes a chord as the Mac does, in its modifier order', () => {
    expect(acceleratorHint('CmdOrCtrl+Shift+Space')).toBe('⇧⌘Space')
    expect(acceleratorHint('Shift+Alt+Ctrl+KeyK')).toBe('⌃⌥⇧K')
    expect(acceleratorHint('Alt+Digit1')).toBe('⌥1')
    expect(acceleratorHint('CmdOrCtrl+ArrowUp')).toBe('⌘↑')
  })
})
