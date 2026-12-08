import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import ScreenCaptureGroup from '@/components/Main/Sidebar/Settings/Sections/Security/ScreenCaptureGroup'
import { calls } from './ipc'

// Which desktop the bundle was built for, switched per test.
const platform = vi.hoisted(() => ({ isMacOS: true, isWindows: false }))
vi.mock('@/lib/platform', async importOriginal => ({
  ...(await importOriginal<typeof import('@/lib/platform')>()),
  get isMacOS() {
    return platform.isMacOS
  },
  get isWindows() {
    return platform.isWindows
  }
}))

const on = (macOS: boolean, windows: boolean) => {
  platform.isMacOS = macOS
  platform.isWindows = windows
}

afterEach(() => on(true, false))

// "Allow screenshots": off by default, which is Rust's cue to keep the window
// out of screen captures; shown only where the system has a way to.
describe('allow screenshots', () => {
  it('is a switch, off by default, that is saved when flipped', async () => {
    render(<ScreenCaptureGroup />)
    const toggle = screen.getByTestId('settings-allow-screenshots-toggle')
    expect(toggle).toHaveAttribute('aria-checked', 'false')

    await userEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-checked', 'true')
    expect(calls('set_settings')).toContainEqual({ patch: { allowScreenshots: true } })
  })

  it('says on macOS that a capture may still show the window', () => {
    render(<ScreenCaptureGroup />)
    expect(screen.getByText(/full-screen screenshots included/)).toBeInTheDocument()
  })

  it('says on Windows what still shows the window', () => {
    on(false, true)
    render(<ScreenCaptureGroup />)
    expect(screen.getByTestId('settings-allow-screenshots-toggle')).toBeInTheDocument()
    expect(screen.getByText(/A photo of the screen still shows it/)).toBeInTheDocument()
  })

  it('is not offered where the system cannot keep the window out', () => {
    on(false, false)
    render(<ScreenCaptureGroup />)
    expect(screen.queryByTestId('settings-allow-screenshots-toggle')).not.toBeInTheDocument()
    expect(screen.queryByText('Screen capture')).not.toBeInTheDocument()
  })
})
