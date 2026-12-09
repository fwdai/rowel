import { describe, it, expect, vi, afterEach } from 'vitest'
import { chord, isAndroid, isIOS, isMobile, isPC } from './platform'

// The `define` in vite.config.ts is what makes `__TAURI_PLATFORM__` exist at
// all: drop it and importing this module throws a ReferenceError rather than
// quietly reading as desktop. A plain vitest run sets no TAURI_ENV_PLATFORM,
// so this is both the define's default and the desktop mapping.
describe('platform', () => {
  it('reads as desktop when the Tauri CLI set no platform', () => {
    expect(__TAURI_PLATFORM__).toBe('')
    expect(isIOS).toBe(false)
    expect(isAndroid).toBe(false)
    expect(isMobile).toBe(false)
  })

  // The values are the CLI's, which names a target by the system part of its
  // Rust triple: macOS is `darwin` there, not `macos`.
  describe('as the Tauri CLI names each target', () => {
    const built = async (platform: string) => {
      vi.stubGlobal('__TAURI_PLATFORM__', platform)
      vi.resetModules()
      return import('./platform')
    }
    afterEach(() => vi.unstubAllGlobals())

    it.each([
      ['darwin', { isMacOS: true, isWindows: false, isPC: false, isMobile: false }],
      ['windows', { isMacOS: false, isWindows: true, isPC: true, isMobile: false }],
      ['linux', { isMacOS: false, isWindows: false, isPC: true, isMobile: false }],
      ['ios', { isMacOS: false, isWindows: false, isPC: false, isMobile: true }],
      ['android', { isMacOS: false, isWindows: false, isPC: false, isMobile: true }]
    ])('%s', async (platform, flags) => {
      expect(await built(platform)).toMatchObject(flags)
    })
  })

  // Not a PC either, so the hint chips read the Apple way — the same default a
  // macOS build gets.
  it('spells shortcut hints with ⌘', () => {
    expect(isPC).toBe(false)
    expect(chord('F')).toBe('⌘F')
  })
})
