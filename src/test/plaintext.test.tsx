import { describe, it, expect } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import type { PlaintextScan } from '@/api/plaintext'
import type { AuditItem } from '@/api/tools'
import {
  clearSession,
  resetPlaintext,
  setPref,
  setView,
  useUi,
  useVault,
  usePlaintext,
  usePrefs
} from '@/store'
import { loginMeta, withEntries } from './utils'
import { calls, mockCommand } from './ipc'

const clean: AuditItem = { score: 4, isWeak: false, isRepeating: false, breached: false }

// One of each kind of file a check reports: what Rust tells the webview of
// them, which is paths, kinds and names, and never a value.
const SCAN: PlaintextScan = {
  home: '/home/me',
  findings: [
    {
      path: '/home/me/code/api/.env',
      kind: 'env',
      names: ['DATABASE_URL', 'STRIPE_KEY'],
      placeholders: [
        'DATABASE_URL=rowel://personal/api/body.DATABASE_URL',
        'STRIPE_KEY=rowel://personal/api/body.STRIPE_KEY'
      ],
      title: 'api'
    },
    { path: '/home/me/.ssh/id_ed25519', kind: 'ssh', names: [], placeholders: [], title: null },
    { path: '/home/me/.aws/credentials', kind: 'aws', names: [], placeholders: [], title: null }
  ]
}

const ENV_ITEM = loginMeta({ id: 'e1', type: 'env', title: 'api', urlHost: '' })

// Health with one healthy login, so the report stands beside the list.
const open = (folders: string[] = ['/home/me/code']) => {
  usePrefs.setState({ scanFolders: folders })
  mockCommand('plaintext_scan', () => SCAN)
  withEntries([loginMeta()], { l1: clean })
  setView('health')
  return render(<Main />)
}

const card = () => screen.getByTestId('health-plaintext')
const rows = () => screen.queryAllByTestId('plaintext-row')

describe('the On this computer card', () => {
  it('waits to be asked while there are no folders to check', () => {
    open([])
    expect(within(card()).getByTestId('health-plaintext-state')).toHaveTextContent('Not checked yet')
    expect(calls('plaintext_scan')).toHaveLength(0)
  })

  it('checks when Health opens with folders listed, and says how many files it found', async () => {
    open()
    expect(await within(card()).findByText('3 files keep secrets in plain text')).toBeInTheDocument()
    expect(calls('plaintext_scan')).toHaveLength(1)
  })

  it('says nothing was found when nothing was', async () => {
    open()
    mockCommand('plaintext_scan', () => ({ home: '/home/me', findings: [] }))
    await userEvent.click(within(card()).getByTestId('health-plaintext-check'))
    expect(await within(card()).findByText('Nothing found')).toBeInTheDocument()
    expect(within(card()).queryByTestId('health-plaintext-review')).not.toBeInTheDocument()
  })

  it('lists the folders under the home folder as ~, and adds one from the system dialog', async () => {
    open()
    await within(card()).findByText('3 files keep secrets in plain text')
    await userEvent.click(within(card()).getByTestId('health-plaintext-folders'))
    expect(within(card()).getByTestId('health-plaintext-folder')).toHaveTextContent('~/code')

    mockCommand('plaintext_add_folder', () => ['/home/me/code', '/srv/site'])
    await userEvent.click(within(card()).getByTestId('health-plaintext-folder-add'))
    expect(await within(card()).findByText('/srv/site')).toBeInTheDocument()
    expect(usePrefs.getState().scanFolders).toEqual(['/home/me/code', '/srv/site'])
    expect(calls('plaintext_scan')).toHaveLength(2)
  })

  it('says why a folder was not added', async () => {
    open()
    await userEvent.click(within(card()).getByTestId('health-plaintext-folders'))
    mockCommand('plaintext_add_folder', () => {
      throw { kind: 'unsupported', message: 'the home folder is too wide to check; pick a project folder in it' }
    })
    await userEvent.click(within(card()).getByTestId('health-plaintext-folder-add'))
    expect(await screen.findByTestId('health-plaintext-folder-error')).toHaveTextContent(
      'the home folder is too wide to check'
    )
  })

  it('takes a folder off the list', async () => {
    open()
    await userEvent.click(within(card()).getByTestId('health-plaintext-folders'))
    await userEvent.click(within(card()).getByTestId('health-plaintext-folder-remove'))
    expect(calls('plaintext_remove_folder')).toEqual([{ path: '/home/me/code' }])
    expect(within(card()).queryByTestId('health-plaintext-folder')).not.toBeInTheDocument()
  })

  // A new vault has no password to score, and is where these files move in.
  it('stands under the empty state of a vault with no passwords, and leads to the files', async () => {
    usePrefs.setState({ scanFolders: ['/home/me/code'] })
    mockCommand('plaintext_scan', () => SCAN)
    withEntries([], {})
    setView('health')
    render(<Main />)
    expect(screen.getByTestId('empty-health')).toBeInTheDocument()
    await userEvent.click(await within(card()).findByTestId('health-plaintext-review'))
    expect(rows()).toHaveLength(3)
  })

  it('is forgotten with the session', async () => {
    open()
    await within(card()).findByText('3 files keep secrets in plain text')
    act(() => clearSession())
    expect(usePlaintext.getState().scan).toBeNull()
  })
})

describe('the files list', () => {
  const review = async () => {
    open()
    await userEvent.click(await within(card()).findByTestId('health-plaintext-review'))
  }

  it('is the Health list under its own title, a row per file', async () => {
    await review()
    expect(useUi.getState().healthFilter).toBe('files')
    expect(screen.getByTestId('list-title')).toHaveTextContent('On this computer')
    expect(rows().map(row => within(row).getByTestId('entry-item-title').textContent)).toEqual([
      '~/code/api/.env',
      '~/.ssh/id_ed25519',
      '~/.aws/credentials'
    ])
    expect(rows()[0]).toHaveTextContent('DATABASE_URL, STRIPE_KEY')
  })

  it('moves a .env after showing what the file will hold and how to run with it', async () => {
    await review()
    mockCommand('plaintext_move_env', () => ENV_ITEM)
    await userEvent.click(within(rows()[0]).getByTestId('plaintext-move-open'))

    const sheet = screen.getByTestId('plaintext-move')
    expect(within(sheet).getByTestId('plaintext-move-placeholders')).toHaveTextContent(
      'DATABASE_URL=rowel://personal/api/body.DATABASE_URL'
    )
    expect(within(sheet).getByTestId('plaintext-move-command')).toHaveTextContent(
      'rowel run --env-file /home/me/code/api/.env -- <your command>'
    )

    await userEvent.click(within(sheet).getByTestId('plaintext-move-confirm'))
    expect(calls('plaintext_move_env')).toEqual([{ path: '/home/me/code/api/.env' }])
    expect(screen.queryByTestId('plaintext-move')).not.toBeInTheDocument()
    expect(rows()).toHaveLength(2)
    expect(useVault.getState().items.map(item => item.id)).toContain('e1')
    expect(screen.getByTestId('notice-toast')).toHaveTextContent('Moved into Rowel')
  })

  it('keeps the sheet up with the reason when the move is refused', async () => {
    await review()
    mockCommand('plaintext_move_env', () => {
      throw { kind: 'unsupported', message: 'this file changed since it was checked; check again' }
    })
    await userEvent.click(within(rows()[0]).getByTestId('plaintext-move-open'))
    await userEvent.click(screen.getByTestId('plaintext-move-confirm'))
    expect(await screen.findByTestId('plaintext-move-error')).toHaveTextContent(
      'this file changed since it was checked'
    )
    expect(rows()).toHaveLength(3)
  })

  // Rust drops a file it could not move, as the id in its placeholders may
  // be spent: the next check brings it back with the placeholders to show.
  it('checks again after a move that failed, and shows what the next one would write', async () => {
    await review()
    mockCommand('plaintext_move_env', () => {
      throw { kind: 'io', message: 'permission denied' }
    })
    const fresh = 'DATABASE_URL=rowel://personal/e2/body.DATABASE_URL'
    mockCommand('plaintext_scan', () => ({
      ...SCAN,
      findings: [{ ...SCAN.findings[0], placeholders: [fresh] }, ...SCAN.findings.slice(1)]
    }))
    await userEvent.click(within(rows()[0]).getByTestId('plaintext-move-open'))
    await userEvent.click(screen.getByTestId('plaintext-move-confirm'))
    expect(await screen.findByTestId('plaintext-move-error')).toBeInTheDocument()
    await waitFor(() =>
      expect(screen.getByTestId('plaintext-move-placeholders')).toHaveTextContent(fresh)
    )
    expect(calls('plaintext_scan')).toHaveLength(2)
  })

  it('quotes a path a shell would read into, in the command to copy', async () => {
    open()
    const path = '/home/me/code/$(id) app/.env'
    mockCommand('plaintext_scan', () => ({
      ...SCAN,
      findings: [{ ...SCAN.findings[0], path }]
    }))
    await userEvent.click(within(card()).getByTestId('health-plaintext-check'))
    await userEvent.click(await within(card()).findByTestId('health-plaintext-review'))
    await userEvent.click(within(rows()[0]).getByTestId('plaintext-move-open'))
    expect(screen.getByTestId('plaintext-move-command')).toHaveTextContent(
      `rowel run --env-file '${path}' -- <your command>`
    )
  })

  // The answer to a move asked in a session that has since ended belongs to
  // the lockbox that was open then, not to the one open now.
  it('leaves a move that lands after a lock out of the session now open', async () => {
    await review()
    let land: (meta: typeof ENV_ITEM) => void = () => {}
    mockCommand('plaintext_move_env', () => new Promise(resolve => (land = resolve)))
    await userEvent.click(within(rows()[0]).getByTestId('plaintext-move-open'))
    await userEvent.click(screen.getByTestId('plaintext-move-confirm'))
    act(() => clearSession())
    await act(async () => land(ENV_ITEM))
    expect(useVault.getState().items).toEqual([])
    expect(usePlaintext.getState().scan).toBeNull()
  })

  it('imports an SSH key and says the file stays', async () => {
    await review()
    const key = rows()[1]
    expect(key).toHaveTextContent('Nothing serves this key from Rowel yet')
    mockCommand('plaintext_import_ssh', () => loginMeta({ id: 's1', type: 'ssh', title: 'id_ed25519' }))
    await userEvent.click(within(key).getByTestId('plaintext-import'))
    expect(calls('plaintext_import_ssh')).toEqual([{ path: '/home/me/.ssh/id_ed25519' }])
    expect(rows()).toHaveLength(2)
  })

  it('only shows a credential file where it is', async () => {
    await review()
    const aws = rows()[2]
    expect(within(aws).queryByTestId('plaintext-move-open')).not.toBeInTheDocument()
    await userEvent.click(within(aws).getByTestId('plaintext-reveal'))
    expect(calls('plaintext_reveal')).toEqual([{ path: '/home/me/.aws/credentials' }])
  })

  it('narrows by path and variable name', async () => {
    await review()
    await userEvent.type(screen.getByTestId('search-input'), 'stripe')
    expect(rows()).toHaveLength(1)
  })

  it('leaves the health score alone', async () => {
    setPref('breachCheck', false)
    await review()
    const found = screen.getByTestId('health-score-card').textContent
    act(() => resetPlaintext())
    expect(screen.getByTestId('health-score-card').textContent).toBe(found)
  })
})
