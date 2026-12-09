import { describe, it, expect, beforeEach, vi } from 'vitest'
import { check } from '@tauri-apps/plugin-updater'
import { checkForUpdate } from './autoUpdate'

const mockUpdate = (version: string, body?: string) => ({
  version,
  body,
  downloadAndInstall: vi.fn().mockResolvedValue(undefined),
  close: vi.fn().mockResolvedValue(undefined)
})

beforeEach(() => vi.clearAllMocks())

describe('checkForUpdate', () => {
  it('stages a found update and returns its version and notes', async () => {
    const update = mockUpdate('1.2.0', 'Bug fixes')
    vi.mocked(check).mockResolvedValue(update as never)

    const result = await checkForUpdate(() => true)

    expect(update.downloadAndInstall).toHaveBeenCalledOnce()
    expect(result).toEqual({ kind: 'staged', version: '1.2.0', notes: 'Bug fixes' })
  })

  it('reports a found update without downloading it when not asked to install', async () => {
    const update = mockUpdate('1.2.0', 'Bug fixes')
    vi.mocked(check).mockResolvedValue(update as never)

    const result = await checkForUpdate(() => false)

    expect(update.downloadAndInstall).not.toHaveBeenCalled()
    expect(update.close).toHaveBeenCalledOnce()
    expect(result).toEqual({ kind: 'available', version: '1.2.0', notes: 'Bug fixes' })
  })

  // The answer is read once the endpoint has replied: a preference switched
  // off while the request was out must not be overruled by the one it left with.
  it('asks whether to install only after the check has answered', async () => {
    const update = mockUpdate('1.2.0')
    let answer!: (found: never) => void
    vi.mocked(check).mockReturnValue(new Promise(resolve => (answer = resolve)))

    let install = true
    const checking = checkForUpdate(() => install)
    install = false
    answer(update as never)

    expect(await checking).toMatchObject({ kind: 'available', version: '1.2.0' })
    expect(update.downloadAndInstall).not.toHaveBeenCalled()
  })

  it('collapses blank release notes to null', async () => {
    vi.mocked(check).mockResolvedValue(mockUpdate('1.2.0', '   ') as never)
    expect(await checkForUpdate(() => true)).toEqual({ kind: 'staged', version: '1.2.0', notes: null })
  })

  it('reports up to date when no update is available', async () => {
    vi.mocked(check).mockResolvedValue(null)
    expect(await checkForUpdate(() => true)).toEqual({ kind: 'uptodate' })
  })

  it('maps a thrown error to an error result instead of throwing', async () => {
    vi.mocked(check).mockRejectedValue(new Error('offline'))
    const result = await checkForUpdate(() => true)
    expect(result.kind).toBe('error')
    expect(result).toMatchObject({ kind: 'error', message: expect.stringContaining('offline') })
  })

  // The updater plugin isn't linked into a mobile build, so no version is ever
  // queried there. Reporting `uptodate` would tell the user the app is current
  // on the strength of a check that never happened.
  it('reports unsupported on mobile rather than claiming the app is current', async () => {
    vi.resetModules()
    vi.doMock('@/lib/platform', () => ({ isIOS: true, isAndroid: false, isMobile: true }))
    try {
      const mobile = await import('./autoUpdate')
      expect(await mobile.checkForUpdate(() => true)).toEqual({ kind: 'unsupported' })
    } finally {
      vi.doUnmock('@/lib/platform')
      vi.resetModules()
    }
  })

  // Installing runs the installer, which would put the app on the machine a
  // portable copy is only visiting — so it is refused here, under whatever
  // the caller asked for, rather than left to each caller to remember.
  it('only reports a found update on a portable copy, even when asked to install', async () => {
    vi.resetModules()
    vi.doMock('@/lib/portable', () => ({ isPortable: true }))
    try {
      const update = mockUpdate('1.2.0', 'Bug fixes')
      const updater = await import('@tauri-apps/plugin-updater')
      vi.mocked(updater.check).mockResolvedValue(update as never)

      const portable = await import('./autoUpdate')
      const result = await portable.checkForUpdate(() => true)

      expect(update.downloadAndInstall).not.toHaveBeenCalled()
      expect(result).toEqual({ kind: 'available', version: '1.2.0', notes: 'Bug fixes' })
    } finally {
      vi.doUnmock('@/lib/portable')
      vi.resetModules()
    }
  })
})
