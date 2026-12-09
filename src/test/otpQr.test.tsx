import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Show from '@/components/Main/Body/Aside/Show'
import { imageDropsClaimed } from '@/store'
import { qrFill } from '@/components/elements/fields/Otp/qr'
import { calls, mockCommand } from './ipc'

// The webview's drag-drop stream, replaced by a hand that can drop a file.
type Handler = (event: { payload: { type: string; paths?: string[] } }) => void
let handlers: Handler[] = []
vi.mock('@tauri-apps/api/webview', () => ({
  getCurrentWebview: () => ({
    onDragDropEvent: (handler: Handler) => {
      handlers.push(handler)
      return Promise.resolve(() => {
        handlers = handlers.filter(h => h !== handler)
      })
    }
  })
}))

const LINK = 'otpauth://totp/Acme:alice@acme.io?secret=JBSWY3DPEHPK3PXP&issuer=Acme'
const FOUND = { status: 'found', link: LINK, issuer: 'Acme', account: 'alice@acme.io' }

const input = (name: string) =>
  document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!

const scanFromDialog = async () => {
  mockCommand('pick_file', () => '/Users/me/Desktop/Screenshot.png')
  await userEvent.click(screen.getByTestId('otp-scan'))
}

beforeEach(() => {
  vi.clearAllMocks()
  handlers = []
})

describe('the one-time-code row reading a QR code', () => {
  it('fills the code, the title and the username from a picked picture', async () => {
    mockCommand('scan_otp_qr', () => FOUND)
    render(<Show type="login" editing />)

    await scanFromDialog()

    await waitFor(() => expect(input('otp').value).toBe(LINK))
    expect(input('title').value).toBe('Acme')
    expect(input('username').value).toBe('alice@acme.io')
    // The proof it works, as for a pasted secret.
    expect(await screen.findByTestId('otp-countdown')).toBeInTheDocument()
    expect(calls('pick_file')).toContainEqual({ kind: 'image', label: 'Images' })
    expect(calls('scan_otp_qr')).toEqual([{ path: '/Users/me/Desktop/Screenshot.png' }])
  })

  it('leaves a title and a username the user already gave', async () => {
    mockCommand('scan_otp_qr', () => FOUND)
    render(<Show type="login" editing />)
    await userEvent.type(input('title'), 'Work SSO')
    await userEvent.type(input('username'), 'me')

    await scanFromDialog()

    await waitFor(() => expect(input('otp').value).toBe(LINK))
    expect(input('title').value).toBe('Work SSO')
    expect(input('username').value).toBe('me')
  })

  it('takes only what a link names', () => {
    const draft = { type: 'login' as const, title: '', username: ' ' }
    expect(qrFill({ ...FOUND, status: 'found', issuer: null, account: null }, draft)).toEqual({
      otp: LINK
    })
    expect(qrFill({ ...FOUND, status: 'found' }, draft)).toEqual({
      otp: LINK,
      title: 'Acme',
      username: 'alice@acme.io'
    })
  })

  const problems: [string, () => unknown, string][] = [
    ['no QR code', () => ({ status: 'none' }), 'No QR code in that picture'],
    [
      'a QR code that sets up no code',
      () => ({ status: 'notOtp' }),
      'That QR code is not a one-time code link'
    ],
    ['a counter-based link', () => ({ status: 'refused' }), 'Not a one-time-password secret'],
    [
      'a picture that cannot be opened',
      () => Promise.reject({ kind: 'other', message: 'the image could not be read' }),
      'That image could not be read.'
    ]
  ]

  for (const [what, answer, message] of problems) {
    it(`says so for ${what}, and fills nothing`, async () => {
      mockCommand('scan_otp_qr', answer)
      render(<Show type="login" editing />)

      await scanFromDialog()

      expect(await screen.findByTestId('otp-qr-error')).toHaveTextContent(message)
      expect(screen.getByRole('alert')).toHaveTextContent(message)
      expect(input('otp').value).toBe('')
      expect(input('title').value).toBe('')
    })
  }

  it('drops the complaint once the row is typed into', async () => {
    render(<Show type="login" editing />)
    await scanFromDialog()
    expect(await screen.findByTestId('otp-qr-error')).toBeInTheDocument()

    await userEvent.type(input('otp'), 'J')

    expect(screen.queryByTestId('otp-qr-error')).not.toBeInTheDocument()
  })

  it('says it is reading while the picture is read', async () => {
    let answer: (value: unknown) => void = () => {}
    mockCommand('scan_otp_qr', () => new Promise(resolve => (answer = resolve)))
    render(<Show type="login" editing />)

    await scanFromDialog()

    expect(await screen.findByTestId('otp-qr-status')).toHaveTextContent('Reading the image…')
    expect(screen.getByTestId('otp-scan')).toBeDisabled()
    await act(async () => answer(FOUND))
    expect(screen.queryByTestId('otp-qr-status')).not.toBeInTheDocument()
    expect(input('otp').value).toBe(LINK)
  })

  it('leaves the row alone when the dialog is dismissed', async () => {
    render(<Show type="login" editing />)

    await userEvent.click(screen.getByTestId('otp-scan'))

    expect(calls('scan_otp_qr')).toHaveLength(0)
    expect(screen.queryByTestId('otp-qr-error')).not.toBeInTheDocument()
  })

  it('reads a pasted screenshot off the clipboard, and pastes text as text', async () => {
    mockCommand('scan_otp_qr_clipboard', () => FOUND)
    render(<Show type="login" editing />)
    expect(input('otp')).toHaveAttribute('placeholder', 'Paste secret, link or QR screenshot')

    await userEvent.click(input('otp'))
    await userEvent.paste('JBSWY3DPEHPK3PXP')
    expect(calls('scan_otp_qr_clipboard')).toHaveLength(0)
    expect(input('otp').value).toBe('JBSWY3DPEHPK3PXP')

    await userEvent.clear(input('otp'))
    // A screenshot on the clipboard: no text in the paste.
    fireEvent.paste(input('otp'), { clipboardData: { getData: () => '' } })

    await waitFor(() => expect(input('otp').value).toBe(LINK))
    expect(calls('scan_otp_qr_clipboard')).toHaveLength(1)
  })

  it('takes a picture dropped on the window, and keeps the card scanner out of it', async () => {
    mockCommand('scan_otp_qr', () => FOUND)
    const { unmount } = render(<Show type="login" editing />)
    expect(imageDropsClaimed()).toBe(true)
    await waitFor(() => expect(handlers.length).toBeGreaterThan(0))

    const send = (payload: { type: string; paths?: string[] }) =>
      act(() => handlers.forEach(handler => handler({ payload })))

    await send({ type: 'enter', paths: ['/Users/me/qr.png'] })
    expect(screen.getByTestId('otp-qr-drop')).toHaveAttribute('data-over', 'true')
    expect(screen.getByTestId('otp-qr-status')).toHaveTextContent('Drop to read the QR code')

    await send({ type: 'drop', paths: ['/Users/me/notes.txt', '/Users/me/qr.png'] })

    await waitFor(() => expect(input('otp').value).toBe(LINK))
    expect(screen.getByTestId('otp-qr-drop')).not.toHaveAttribute('data-over')
    expect(calls('scan_otp_qr')).toEqual([{ path: '/Users/me/qr.png' }])

    unmount()
    expect(imageDropsClaimed()).toBe(false)
  })

  it('ignores a drop that holds no picture', async () => {
    render(<Show type="login" editing />)
    await waitFor(() => expect(handlers.length).toBeGreaterThan(0))

    await act(() =>
      handlers.forEach(handler =>
        handler({ payload: { type: 'drop', paths: ['/Users/me/export.csv'] } })
      )
    )

    expect(calls('scan_otp_qr')).toHaveLength(0)
  })

  it('claims nothing and offers nothing while the entry is only read', () => {
    render(<Show type="login" />)
    expect(imageDropsClaimed()).toBe(false)
    expect(screen.queryByTestId('otp-scan')).not.toBeInTheDocument()
  })
})
