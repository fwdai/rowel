import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import UpdateToast from '@/components/elements/UpdateToast'
import { useApp, setUpdateFound } from '@/store'
import { check } from '@tauri-apps/plugin-updater'
import { restartForUpdate } from '@/api/autoUpdate'

vi.mock('@/api/autoUpdate', () => ({ restartForUpdate: vi.fn().mockResolvedValue(undefined) }))

// What the release endpoint answers a check with (the plugin is faked in
// `setup.ts`): a newer version whose download lands, or does not.
const release = (downloadAndInstall: () => Promise<void>) =>
  ({ version: '1.2.0', downloadAndInstall: vi.fn(downloadAndInstall) }) as never

beforeEach(() => {
  vi.clearAllMocks()
})

describe('UpdateToast', () => {
  it('renders nothing when no update was found and no check is running', () => {
    const { container } = render(<UpdateToast />)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows the staged version + notes and restarts on "Restart Now"', async () => {
    setUpdateFound({ kind: 'staged', version: '1.2.0', notes: 'Fixes a crash' })
    render(<UpdateToast />)

    expect(screen.getByText('Update Ready')).toBeInTheDocument()
    expect(screen.getByText('Version 1.2.0 has been downloaded.')).toBeInTheDocument()
    expect(screen.getByText('Fixes a crash')).toBeInTheDocument()

    await userEvent.click(screen.getByText('Restart Now'))
    expect(restartForUpdate).toHaveBeenCalledOnce()
  })

  it('dismisses the toast on "Later" without restarting', async () => {
    setUpdateFound({ kind: 'staged', version: '1.2.0', notes: null })
    render(<UpdateToast />)

    await userEvent.click(screen.getByText('Later'))
    expect(restartForUpdate).not.toHaveBeenCalled()
    expect(useApp.getState().update.version).toBeNull()
  })

  it('offers a version that was only found, and stages it on "Install"', async () => {
    const update = release(() => Promise.resolve())
    vi.mocked(check).mockResolvedValue(update)
    setUpdateFound({ kind: 'available', version: '1.2.0', notes: 'Fixes a crash' })
    render(<UpdateToast />)

    expect(screen.getByText('Update Available')).toBeInTheDocument()
    expect(screen.getByText('Version 1.2.0 is available.')).toBeInTheDocument()
    expect(screen.queryByText('Restart Now')).not.toBeInTheDocument()

    await userEvent.click(screen.getByText('Install'))
    expect(await screen.findByText('Restart Now')).toBeInTheDocument()
    expect((update as { downloadAndInstall: unknown }).downloadAndInstall).toHaveBeenCalledOnce()
  })

  it('leaves a found version where it is on "Later"', async () => {
    setUpdateFound({ kind: 'available', version: '1.2.0', notes: null })
    render(<UpdateToast />)

    await userEvent.click(screen.getByText('Later'))
    expect(check).not.toHaveBeenCalled()
    expect(useApp.getState().update.version).toBeNull()
  })

  it('gives way to the failure when the download does not land', async () => {
    vi.mocked(check).mockResolvedValue(release(() => Promise.reject(new Error('offline'))))
    setUpdateFound({ kind: 'available', version: '1.2.0', notes: null })
    render(<UpdateToast />)

    await userEvent.click(screen.getByText('Install'))
    expect(await screen.findByText('Update check failed.')).toBeInTheDocument()
    expect(screen.queryByText('Update Available')).not.toBeInTheDocument()
  })
})
