import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Show from '@/components/Main/Body/Aside/Show'
import { qrFill } from '@/components/elements/fields/Otp/qr'
import { calls, mockCommand } from './ipc'

const LINK = 'otpauth://totp/Acme:alice@acme.io?secret=JBSWY3DPEHPK3PXP&issuer=Acme'
const SECRET = 'JBSWY3DPEHPK3PXP'
const FOUND = { status: 'found', link: LINK, issuer: 'Acme', account: 'alice@acme.io' }

const input = (name: string) =>
  document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!

const scanFromDialog = async () => {
  mockCommand('pick_file', () => '/Users/me/Desktop/Screenshot.png')
  await userEvent.click(screen.getByTestId('otp-scan'))
}

beforeEach(() => {
  vi.clearAllMocks()
})

describe('the one-time-code row reading a QR code', () => {
  it('fills the code, the title and the username from a picked picture', async () => {
    mockCommand('scan_otp_qr', () => FOUND)
    render(<Show type="login" editing />)

    await scanFromDialog()

    await waitFor(() => expect(input('otp').value).toBe(SECRET))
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

    await waitFor(() => expect(input('otp').value).toBe(SECRET))
    expect(input('title').value).toBe('Work SSO')
    expect(input('username').value).toBe('me')
  })

  it('takes only what a link names', () => {
    const draft = { type: 'login' as const, title: '', username: ' ' }
    expect(qrFill({ ...FOUND, status: 'found', issuer: null, account: null }, draft)).toEqual({
      otp: SECRET
    })
    expect(qrFill({ ...FOUND, status: 'found' }, draft)).toEqual({
      otp: SECRET,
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
    expect(input('otp').value).toBe(SECRET)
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

    await waitFor(() => expect(input('otp').value).toBe(SECRET))
    expect(calls('scan_otp_qr_clipboard')).toHaveLength(1)
  })

  it('keeps a scanned link as a pasted one is kept', () => {
    const draft = { type: 'login' as const, title: 'Acme', username: 'alice' }
    // The defaults collapse to the seed; parameters of its own stay with the link.
    expect(qrFill({ ...FOUND, status: 'found' }, draft)).toEqual({ otp: SECRET })
    const eight = `otpauth://totp/Acme:alice?secret=${SECRET}&digits=8`
    expect(qrFill({ ...FOUND, status: 'found', link: eight }, draft)).toEqual({ otp: eight })
  })

  it('reads one picture at a time', async () => {
    let answer: (value: unknown) => void = () => {}
    mockCommand('scan_otp_qr', () => new Promise(resolve => (answer = resolve)))
    mockCommand('scan_otp_qr_clipboard', () => ({ status: 'none' }))
    render(<Show type="login" editing />)
    await scanFromDialog()
    await screen.findByTestId('otp-qr-status')

    // A screenshot pasted while the picked picture is still being read.
    fireEvent.paste(input('otp'), { clipboardData: { getData: () => '' } })
    await act(async () => answer(FOUND))

    expect(calls('scan_otp_qr_clipboard')).toHaveLength(0)
    expect(input('otp').value).toBe(SECRET)
    expect(screen.queryByTestId('otp-qr-error')).not.toBeInTheDocument()
  })

  it('lets a picture go when the row was typed into while it was read', async () => {
    let answer: (value: unknown) => void = () => {}
    mockCommand('scan_otp_qr', () => new Promise(resolve => (answer = resolve)))
    render(<Show type="login" editing />)
    await scanFromDialog()
    await screen.findByTestId('otp-qr-status')

    await userEvent.type(input('otp'), 'GEZDGNBVGY3TQOJQ')
    await act(async () => answer(FOUND))

    expect(input('otp').value).toBe('GEZDGNBVGY3TQOJQ')
    expect(input('title').value).toBe('')
    expect(screen.queryByTestId('otp-qr-status')).not.toBeInTheDocument()
  })

  it('offers nothing while the entry is only read', () => {
    render(<Show type="login" />)
    expect(screen.queryByTestId('otp-scan')).not.toBeInTheDocument()
  })
})
