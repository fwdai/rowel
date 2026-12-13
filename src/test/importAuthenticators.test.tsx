import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Settings from '@/components/Main/Sidebar/Settings'
import { calls, mockCommand } from './ipc'

// The webview's drag-drop stream, replaced by a hand that can drop files (see
// importDrop.test.tsx).
type Handler = (event: { payload: { type: string; paths: string[] } }) => void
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

beforeEach(() => vi.clearAllMocks())

const drop = async (paths: string[]) => {
  await waitFor(() => expect(handlers.length).toBeGreaterThan(0))
  await act(async () => {
    for (const handler of [...handlers]) handler({ payload: { type: 'drop', paths } })
  })
}

const openImport = async () => {
  const { container } = render(<Settings />)
  await userEvent.click(container.querySelector('.settings-button')!)
  await userEvent.click(screen.getByTestId('settings-nav-import'))
}

const report = (dryRun: boolean, counts: { imported: number; attached: number }) => ({
  total: 3,
  imported: dryRun ? 0 : counts.imported,
  attached: counts.attached,
  skipped: 1,
  duplicates: 0,
  dryRun,
  errors: [{ row: 2, message: 'counter-based (HOTP) codes are not supported' }],
  warnings: [],
  entries: []
})

const PICTURES = ['/tmp/transfer-1.png', '/tmp/transfer-2.png']

describe('the authenticator tiles of Settings › Import', () => {
  it('reads the pictures picked for Google Authenticator and says which codes went onto logins', async () => {
    mockCommand('pick_files', () => PICTURES)
    mockCommand('import_qr_images', ({ dryRun }) =>
      report(dryRun as boolean, { imported: 1, attached: 1 })
    )
    await openImport()

    await userEvent.click(screen.getByTestId('import-tile-google'))

    expect(calls('pick_files')).toEqual([{ kind: 'importImages', label: 'Images' }])
    expect(await screen.findByTestId('import-attached')).toHaveTextContent(
      '1 code to add to an existing login'
    )
    expect(screen.getByText('transfer-1.png, transfer-2.png')).toBeInTheDocument()
    expect(screen.getByTestId('import-tile-google')).toHaveClass('border-accent')

    await userEvent.click(screen.getByTestId('import-commit'))

    expect(calls('import_qr_images')).toEqual([
      { paths: PICTURES, dryRun: true },
      { paths: PICTURES, dryRun: false }
    ])
    expect(
      await screen.findByText(/Imported 1 · 1 code added to an existing login · 1 skipped/)
    ).toBeInTheDocument()
    await waitFor(() => expect(calls('sync_now')).toHaveLength(1))
  })

  it('says so when the pictures hold no code it reads', async () => {
    mockCommand('pick_files', () => PICTURES)
    await openImport()

    await userEvent.click(screen.getByTestId('import-tile-google'))

    expect(await screen.findByTestId('import-error')).toHaveTextContent(
      'No QR code with one-time codes in these pictures'
    )
  })

  it('starts nothing when the picker is dismissed', async () => {
    await openImport()

    await userEvent.click(screen.getByTestId('import-tile-google'))

    await waitFor(() => expect(calls('pick_files')).toHaveLength(1))
    expect(calls('import_qr_images')).toEqual([])
    expect(screen.queryByTestId('import-result')).not.toBeInTheDocument()
  })

  it('reads an Aegis or 2FAS file under its own format', async () => {
    mockCommand('pick_file', ({ kind }) => (kind === 'import' ? '/tmp/backup.2fas' : null))
    await openImport()

    await userEvent.click(screen.getByTestId('import-tile-2fas'))
    await waitFor(() =>
      expect(calls('import_entries')).toEqual([
        { path: '/tmp/backup.2fas', format: '2fas', dryRun: true }
      ])
    )

    await userEvent.click(screen.getByTestId('import-tile-aegis'))
    await waitFor(() => expect(calls('import_entries')).toHaveLength(2))
    expect(calls('import_entries')[1]).toMatchObject({ format: 'aegis' })
  })

  it('asks for an export without encryption when the file is encrypted', async () => {
    mockCommand('pick_file', () => '/tmp/aegis-export.json')
    mockCommand('import_entries', () =>
      Promise.reject({ kind: 'encryptedExport', message: 'this export is encrypted' })
    )
    await openImport()

    await userEvent.click(screen.getByTestId('import-tile-aegis'))

    expect(await screen.findByTestId('import-error')).toHaveTextContent(
      'This export is encrypted. Export again without encryption, then import that file.'
    )
  })

  // Pictures dropped on the pane are the QR codes of an authenticator, all of
  // them read together; anything else dropped with them is an export, sniffed.
  it('reads pictures dropped on the pane together, and sniffs anything else', async () => {
    mockCommand('import_qr_images', ({ dryRun }) =>
      report(dryRun as boolean, { imported: 2, attached: 0 })
    )
    await openImport()

    await drop(PICTURES)
    await waitFor(() =>
      expect(calls('import_qr_images')).toEqual([{ paths: PICTURES, dryRun: true }])
    )
    expect(await screen.findByTestId('import-commit')).toBeInTheDocument()
    expect(screen.queryByTestId('import-attached')).not.toBeInTheDocument()

    await drop(['/tmp/export.csv', '/tmp/transfer-1.png'])
    await waitFor(() =>
      expect(calls('import_entries')).toEqual([
        { path: '/tmp/export.csv', format: 'auto', dryRun: true }
      ])
    )
  })
})
