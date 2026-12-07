import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Language from '@/components/Main/Sidebar/Settings/Sections/Language'
import { runStartupUpdateCheck, runUpdateCheck, useApp, usePrefs } from '@/store'
import { check } from '@tauri-apps/plugin-updater'
import { calls } from './ipc'

// What the release endpoint answers a check with (the plugin is faked in
// `setup.ts`): a newer version, and whether its download was asked for.
const release = () => ({
  version: '1.2.0',
  downloadAndInstall: vi.fn().mockResolvedValue(undefined),
  close: vi.fn().mockResolvedValue(undefined)
})

beforeEach(() => {
  vi.clearAllMocks()
  // The launch check stands down in a dev build, which is what vitest is.
  vi.stubEnv('DEV', false)
})
afterEach(() => vi.unstubAllEnvs())

// "Install updates automatically": on, a check stages what it finds; off, it
// only says a version exists and downloads nothing until asked.
describe('automatic updates', () => {
  it('installs what a check finds while the setting is on', async () => {
    const atLaunch = release()
    vi.mocked(check).mockResolvedValue(atLaunch as never)
    await runStartupUpdateCheck()
    expect(atLaunch.downloadAndInstall).toHaveBeenCalledOnce()
    expect(useApp.getState().update).toMatchObject({ version: '1.2.0', staged: true })

    const onDemand = release()
    vi.mocked(check).mockResolvedValue(onDemand as never)
    await runUpdateCheck()
    expect(onDemand.downloadAndInstall).toHaveBeenCalledOnce()
  })

  it('only reports what a check finds while the setting is off', async () => {
    usePrefs.setState({ autoUpdate: false })
    const update = release()
    vi.mocked(check).mockResolvedValue(update as never)

    await runStartupUpdateCheck()
    expect(useApp.getState().update).toMatchObject({ version: '1.2.0', staged: false })

    await runUpdateCheck()
    expect(useApp.getState().update).toMatchObject({ version: '1.2.0', staged: false })
    expect(check).toHaveBeenCalledTimes(2)
    expect(update.downloadAndInstall).not.toHaveBeenCalled()
  })

  it('keeps a staged update through a later check that fails', async () => {
    vi.mocked(check).mockResolvedValue(release() as never)
    await runUpdateCheck()

    vi.mocked(check).mockRejectedValue(new Error('offline'))
    await runUpdateCheck()
    expect(useApp.getState().update).toMatchObject({ version: '1.2.0', staged: true })
  })

  it('is on for a fresh install and switched off from Settings › General', async () => {
    render(<Language />)
    const toggle = screen.getByTestId('settings-auto-update-toggle')
    expect(usePrefs.getState().autoUpdate).toBe(true)

    await userEvent.click(toggle)
    expect(usePrefs.getState().autoUpdate).toBe(false)
    expect(calls('set_settings').slice(-1)[0]).toEqual({ patch: { autoUpdate: false } })
  })
})
