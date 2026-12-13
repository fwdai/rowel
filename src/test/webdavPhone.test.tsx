import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Start from '@/components/Start'
import { setupAccountFailed } from '@/store'
import { evaluate, MIN_LENGTH } from '@/services/strength'
import { calls } from './ipc'
import { seedApp } from './utils'
import { setLayout } from './layout'

// The phone build: WebDAV is offered there (HTTP works everywhere), a folder
// is not, and the first run is the same screens at a phone's width.
vi.mock('@/lib/platform', () => ({
  isIOS: true,
  isAndroid: false,
  isMobile: true,
  isPC: false,
  chord: (key: string) => `⌘${key}`
}))

// The setup screen's scoring loads zxcvbn; length is all these passwords need.
vi.mock('@/services/strength', async importOriginal => ({
  ...(await importOriginal<typeof import('@/services/strength')>()),
  evaluate: vi.fn()
}))

// Typed in one go: what is checked is where it lands, not each keystroke.
const fill = async (field: HTMLElement, text: string) => {
  await userEvent.click(field)
  await userEvent.paste(text)
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(evaluate).mockImplementation(async password => ({
    score: 4,
    warning: '',
    suggestions: [],
    tooShort: password.length < MIN_LENGTH,
    acceptable: password.length >= MIN_LENGTH
  }))
  setLayout('compact')
  seedApp({ providers: ['googleDrive', 'dropbox', 'webDav'] })
})

describe('the WebDAV form, on a phone', () => {
  it('is offered beside the clouds and connects from the first run', async () => {
    render(<Start />)
    await userEvent.click(screen.getByTestId('start-cloud-button'))
    expect(screen.getByTestId('start-webdav-button')).toHaveTextContent('Continue with WebDAV')
    expect(screen.queryByTestId('start-folder-button')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('start-webdav-button'))
    const form = screen.getByTestId('start-webdav-form')
    // The address brings up the keyboard with `/` and `.com` on it, and
    // nothing typed is capitalised or corrected.
    const url = within(form).getByLabelText('Folder address')
    expect(url).toHaveAttribute('type', 'url')
    expect(url).toHaveAttribute('inputmode', 'url')
    expect(url).toHaveAttribute('autocapitalize', 'none')
    const user = within(form).getByLabelText('Username')
    expect(user).toHaveAttribute('autocorrect', 'off')
    const password = within(form).getByLabelText('Password')
    expect(password).toHaveAttribute('type', 'password')

    await fill(url, 'https://nas.example.com:5006/home/')
    await fill(user, 'alex')
    await fill(password, 'pw')
    await userEvent.click(screen.getByTestId('start-webdav-form-connect'))
    expect(calls('setup_connect')).toEqual([
      {
        provider: 'webDav',
        login: { url: 'https://nas.example.com:5006/home/', user: 'alex', password: 'pw' }
      }
    ])

    const untrusted = 'the certificate of nas.example.com is not one this device trusts'
    await act(async () => setupAccountFailed(untrusted))
    expect(screen.getByRole('alert')).toHaveTextContent(untrusted)
  })

  // The first run's buttons span the phone's width, the answer on top.
  it('stacks its buttons full width, Connect first', async () => {
    render(<Start />)
    const passphrase = 'a-strong-passphrase-2026'
    await userEvent.click(screen.getByTestId('start-setup-button'))
    await fill(screen.getByTestId('setup-password-input'), passphrase)
    await fill(screen.getByTestId('setup-confirm-password-input'), passphrase)
    await userEvent.click(screen.getByTestId('setup-continue-button'))
    await userEvent.click(await screen.findByTestId('setup-webdav-connect'))

    const connect = screen.getByTestId('start-webdav-form-connect')
    const cancel = screen.getByTestId('start-webdav-form-cancel')
    expect(connect.parentElement).toBe(cancel.parentElement)
    expect(connect.parentElement).toHaveClass('flex-col')
    expect(connect.compareDocumentPosition(cancel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    for (const button of [connect, cancel]) expect(button).toHaveClass('w-full')
  })
})
