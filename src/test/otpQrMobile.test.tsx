import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Show from '@/components/Main/Body/Aside/Show'
import { calls, mockCommand } from './ipc'

// The whole module graph reads as a phone: the row's control asks where the
// picture comes from, as the card scanner's does.
vi.mock('@/lib/platform', () => ({
  isIOS: true,
  isAndroid: false,
  isMobile: true,
  isPC: false,
  chord: (key: string) => `⌘${key}`
}))

const LINK = 'otpauth://totp/Acme:alice@acme.io?secret=JBSWY3DPEHPK3PXP&issuer=Acme'
const FOUND = { status: 'found', link: LINK, issuer: 'Acme', account: 'alice@acme.io' }

const BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe0])
const PHOTO = new File([BYTES], 'IMG_0042.jpg', { type: 'image/jpeg' })

const input = (name: string) =>
  document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!

const openSheet = async () => {
  render(<Show type="login" editing />)
  await userEvent.click(screen.getByTestId('otp-scan'))
}

beforeEach(() => vi.clearAllMocks())

describe('reading a QR code on a phone', () => {
  it('asks where the picture comes from before anything opens', async () => {
    await openSheet()

    const sheet = screen.getByTestId('otp-qr-source-sheet')
    expect(sheet).toHaveTextContent('Scan QR code')
    expect(sheet).toHaveTextContent('Take Photo')
    expect(sheet).toHaveTextContent('Photo Library')
    expect(calls('pick_file')).toHaveLength(0)
    expect(input('otp')).toHaveAttribute('placeholder', 'Paste secret or link')
  })

  it('reads a photo the camera took from its bytes', async () => {
    mockCommand('scan_otp_qr_bytes', () => FOUND)
    await openSheet()

    await userEvent.upload(screen.getByTestId('otp-qr-source-capture'), PHOTO)

    await waitFor(() => expect(input('otp').value).toBe('JBSWY3DPEHPK3PXP'))
    expect(input('title').value).toBe('Acme')
    expect(screen.queryByTestId('otp-qr-source-sheet')).not.toBeInTheDocument()
    expect(calls('scan_otp_qr_bytes')).toEqual([BYTES])
  })

  it('reads a photo from the library through the granted dialog', async () => {
    mockCommand('pick_file', () => '/var/mobile/tmp/IMG_0042.jpg')
    mockCommand('scan_otp_qr', () => FOUND)
    await openSheet()

    await userEvent.click(screen.getByTestId('otp-qr-source-library'))

    await waitFor(() => expect(input('otp').value).toBe('JBSWY3DPEHPK3PXP'))
    expect(calls('pick_file')).toEqual([{ kind: 'image', label: 'Images' }])
    expect(screen.queryByTestId('otp-qr-source-sheet')).not.toBeInTheDocument()
  })

  it('leaves the question open when the library is backed out of', async () => {
    await openSheet()

    await userEvent.click(screen.getByTestId('otp-qr-source-library'))

    expect(screen.getByTestId('otp-qr-source-sheet')).toBeInTheDocument()
    expect(calls('scan_otp_qr')).toHaveLength(0)
  })

  it('says why a photo filled nothing in', async () => {
    mockCommand('scan_otp_qr_bytes', () => ({ status: 'notOtp' }))
    await openSheet()

    await userEvent.upload(screen.getByTestId('otp-qr-source-capture'), PHOTO)

    expect(await screen.findByTestId('otp-qr-error')).toHaveTextContent(
      'That QR code is not a one-time code link'
    )
  })
})
