import { describe, it, expect, beforeEach } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import { EVENTS } from '@/api/events'
import type { LockboxEntry, TransferReport } from '@/api/across'
import type { Workspace } from '@/api/types'
import {
  clearSession,
  dropOtherLockboxes,
  initialApp,
  loadOtherLockboxes,
  setApp,
  setFilterQuery,
  setFilterType,
  setSyncStatus,
  useAcross,
  useApp,
  useVault
} from '@/store'
import { subscribeToEvents } from '@/store/events'
import { appStatusDefault, calls, mockCommand } from './ipc'
import { emitEvent } from './events'
import { setLayout } from './layout'
import { deferred, loginMeta, seedApp, withEntries } from './utils'

const LOCKBOXES: Workspace[] = [
  { id: 'default', name: null },
  { id: 'work', name: 'Work', color: 'teal', itemCount: 12 },
  { id: 'home', name: 'Home' },
  { id: 'acme', name: 'Acme', server: 'https://rowel.acme.example' }
]

const elsewhere = (workspaceId: string, id: string, title: string): LockboxEntry => ({
  ...loginMeta({ id, title, urlHost: '' }),
  workspaceId
})

const OTHERS = [
  elsewhere('work', 'w1', 'Bank of Work'),
  elsewhere('home', 'h1', 'Bank at home'),
  elsewhere('home', 'h2', 'Groceries'),
  elsewhere('acme', 'a1', 'Bank of Acme')
]

const report = (done: string[], failed: TransferReport['failed'] = []): TransferReport => ({
  done,
  failed
})

const lockboxes = (list = LOCKBOXES) => seedApp({ workspaces: list, activeWorkspace: 'default' })

const search = (query: string) => act(() => setFilterQuery(query))

beforeEach(() => {
  lockboxes()
  withEntries([loginMeta({ id: 'l1', title: 'Google' }), loginMeta({ id: 'l2', title: 'Mailbox' })])
  mockCommand('other_lockbox_entries', () => OTHERS)
})

describe('search across lockboxes', () => {
  it('lists what the other lockboxes match under the open one, a section per lockbox', async () => {
    render(<Main />)
    await search('bank')

    const sections = await screen.findByTestId('other-lockboxes')
    const groups = within(sections).getAllByRole('group')
    expect(groups.map(group => group.getAttribute('data-testid'))).toEqual([
      'other-lockbox-work',
      'other-lockbox-home',
      'other-lockbox-acme'
    ])
    const work = within(screen.getByTestId('other-lockbox-work'))
    expect(work.getByText('Work')).toBeInTheDocument()
    expect(work.getByText('Bank of Work')).toBeInTheDocument()
    const home = within(screen.getByTestId('other-lockbox-home'))
    expect(home.getByText('Bank at home')).toBeInTheDocument()
    expect(home.queryByText('Groceries')).not.toBeInTheDocument()
    // The open lockbox's own list says it has none, above the others' matches.
    expect(screen.getByTestId('empty-search')).toBeInTheDocument()
  })

  it('reads the other lockboxes once, when a search first asks', async () => {
    render(<Main />)
    expect(calls('other_lockbox_entries')).toHaveLength(0)

    await search('bank')
    await screen.findByTestId('other-lockboxes')
    await search('groc')
    await search('ban')

    expect(calls('other_lockbox_entries')).toHaveLength(1)
    expect(screen.getByText('Bank of Work')).toBeInTheDocument()
  })

  it('narrows the others by the kind the list is narrowed to', async () => {
    render(<Main />)
    await search('bank')
    await screen.findByTestId('other-lockboxes')

    act(() => setFilterType('note'))

    expect(screen.queryByTestId('other-lockboxes')).not.toBeInTheDocument()
  })

  it('opens a row by switching to its lockbox and selecting it there', async () => {
    mockCommand('workspace_select', () => ({
      entries: [loginMeta({ id: 'w1', title: 'Bank of Work' })],
      syncConfigured: false,
      session: 7
    }))
    mockCommand('app_status', () => ({
      ...appStatusDefault(),
      workspaces: LOCKBOXES,
      activeWorkspace: 'work'
    }))
    render(<Main />)
    await search('bank')

    await userEvent.click(await screen.findByTitle('Open in Work'))

    await waitFor(() => expect(useVault.getState().currentId).toBe('w1'))
    expect(calls('workspace_select')).toEqual([{ id: 'work' }])
    expect(useApp.getState().status?.activeWorkspace).toBe('work')
  })
})

describe('what search holds of the other lockboxes', () => {
  const loaded = async () => {
    loadOtherLockboxes()
    await waitFor(() => expect(useAcross.getState().entries).toHaveLength(OTHERS.length))
  }

  it('goes with the session, and the next search reads again', async () => {
    await loaded()

    clearSession()

    expect(useAcross.getState().entries).toBeNull()
    await loaded()
    expect(calls('other_lockbox_entries')).toHaveLength(2)
  })

  it('goes when a lockbox comes or goes, and stays for anything else', async () => {
    await loaded()

    setApp({ ...appStatusDefault(), workspaces: LOCKBOXES.map(w => ({ ...w, itemCount: 3 })) })
    expect(useAcross.getState().entries).toHaveLength(OTHERS.length)

    setApp({ ...appStatusDefault(), workspaces: LOCKBOXES.slice(0, 2) })
    expect(useAcross.getState().entries).toBeNull()
  })

  it('goes when another lockbox’s items change, and stays when the open one’s do', async () => {
    subscribeToEvents()
    await loaded()

    emitEvent(EVENTS.vaultMerged, { entries: [] })
    expect(useAcross.getState().entries).toHaveLength(OTHERS.length)

    emitEvent(EVENTS.workspacesItems, undefined)
    expect(useAcross.getState().entries).toBeNull()
  })

  it('keeps nothing a read brings back after the session ended', async () => {
    const answer = deferred<LockboxEntry[]>()
    mockCommand('other_lockbox_entries', () => answer.promise)
    loadOtherLockboxes()

    clearSession()
    answer.resolve(OTHERS)
    await act(() => answer.promise)

    expect(useAcross.getState().entries).toBeNull()
    expect(calls('other_lockbox_entries')).toHaveLength(1)
  })

  // A search is waiting on the read: its answer is stale, and it is asked
  // again so the search is not left without the other lockboxes.
  it('is read again for a search still open when it is dropped while a read is out', async () => {
    const first = deferred<LockboxEntry[]>()
    mockCommand('other_lockbox_entries', () => first.promise)
    render(<Main />)
    await search('bank')
    await waitFor(() => expect(calls('other_lockbox_entries')).toHaveLength(1))

    mockCommand('other_lockbox_entries', () => OTHERS)
    act(() => dropOtherLockboxes())
    first.resolve([])
    await act(() => first.promise)

    expect(await screen.findByText('Bank of Work')).toBeInTheDocument()
  })

  // Rust turns a read away while a sync holds the lockboxes. That is not the
  // other lockboxes holding no match, and the search does not settle for it.
  describe('after a read that failed', () => {
    const busy = () => Promise.reject({ kind: 'syncBusy', message: 'a sync is already running' })

    const turnedAway = async () => {
      mockCommand('other_lockbox_entries', busy)
      render(<Main />)
      await search('ban')
      await waitFor(() => expect(calls('other_lockbox_entries')).toHaveLength(1))
      expect(useAcross.getState().entries).toBeNull()
      mockCommand('other_lockbox_entries', () => OTHERS)
    }

    it('asks again at the next keystroke', async () => {
      await turnedAway()

      await search('bank')

      expect(await screen.findByText('Bank of Work')).toBeInTheDocument()
    })

    it('asks again when the sync ends, with the search as it was', async () => {
      act(() => setSyncStatus({ ...initialApp.sync, inProgress: true, seq: 1 }))
      await turnedAway()

      act(() => setSyncStatus({ ...initialApp.sync, inProgress: false, seq: 2 }))

      expect(await screen.findByText('Bank of Work')).toBeInTheDocument()
    })
  })
})

describe('moving and copying to another lockbox', () => {
  const openMenu = async () => {
    render(<Main />)
    await userEvent.click(await screen.findByText('Mailbox'))
    await userEvent.click(await screen.findByTestId('more-actions-button'))
  }

  it('offers every other lockbox but an org one, even when that is a single one', async () => {
    lockboxes([LOCKBOXES[0], LOCKBOXES[1], LOCKBOXES[3]])
    await openMenu()

    await userEvent.click(screen.getByTestId('move-entry-button'))

    const dialog = await screen.findByTestId('transfer-dialog')
    expect(within(dialog).getByText('Move to…')).toBeInTheDocument()
    expect(within(dialog).getByTestId('transfer-target-work')).toHaveTextContent('Work')
    expect(within(dialog).queryByTestId('transfer-target-acme')).not.toBeInTheDocument()
    expect(within(dialog).getByTestId('transfer-target-work')).toHaveFocus()
  })

  it('walks the lockboxes with the arrows', async () => {
    await openMenu()
    await userEvent.click(screen.getByTestId('copy-entry-button'))
    await screen.findByTestId('transfer-dialog')

    expect(screen.getByTestId('transfer-target-work')).toHaveFocus()
    await userEvent.keyboard('{ArrowDown}')
    expect(screen.getByTestId('transfer-target-home')).toHaveFocus()
    await userEvent.keyboard('{ArrowDown}')
    expect(screen.getByTestId('transfer-target-work')).toHaveFocus()
  })

  it('is not offered with nowhere to go, nor out of an org lockbox', async () => {
    lockboxes([LOCKBOXES[0], LOCKBOXES[3]])
    const { unmount } = render(<Main />)
    await userEvent.click(await screen.findByText('Mailbox'))
    await userEvent.click(await screen.findByTestId('more-actions-button'))
    expect(screen.queryByTestId('move-entry-button')).not.toBeInTheDocument()
    unmount()

    seedApp({ workspaces: LOCKBOXES, activeWorkspace: 'acme' })
    await openMenu()
    expect(screen.queryByTestId('copy-entry-button')).not.toBeInTheDocument()
  })

  it('moves the item out of the list and says where it went', async () => {
    await openMenu()
    await userEvent.click(screen.getByTestId('move-entry-button'))

    await userEvent.click(await screen.findByTestId('transfer-target-work'))

    await waitFor(() => expect(screen.queryByTestId('transfer-dialog')).not.toBeInTheDocument())
    expect(calls('entries_move')).toEqual([{ ids: ['l2'], workspaceId: 'work' }])
    expect(useVault.getState().items.map(entry => entry.id)).toEqual(['l1'])
    expect(useVault.getState().currentId).toBeNull()
    expect(screen.getByText('Moved to Work.')).toBeInTheDocument()
  })

  it('tells of an item it could not take out of this lockbox, and keeps it listed', async () => {
    mockCommand('entries_move', () =>
      report([], [{ id: 'l2', inBoth: true, error: { kind: 'other', message: 'disk' } }])
    )
    await openMenu()
    await userEvent.click(screen.getByTestId('move-entry-button'))

    await userEvent.click(await screen.findByTestId('transfer-target-work'))

    expect(
      await screen.findByText(
        '1 item is now in both lockboxes: it could not be removed from this one.'
      )
    ).toBeInTheDocument()
    expect(useVault.getState().items.map(entry => entry.id)).toEqual(['l1', 'l2'])
  })

  it('says why an item was refused, the attachment limit in words', async () => {
    mockCommand('entries_copy', () =>
      report([], [{ id: 'l2', inBoth: false, error: { kind: 'vaultFull', message: 'full' } }])
    )
    await openMenu()
    await userEvent.click(screen.getByTestId('copy-entry-button'))

    await userEvent.click(await screen.findByTestId('transfer-target-work'))

    expect(
      await screen.findByText(
        '1 item could not be copied. Work has no room for those files (128 MB limit).'
      )
    ).toBeInTheDocument()
  })

  it('stays open on a refusal of the whole, for another lockbox to be picked', async () => {
    mockCommand('entries_move', () =>
      Promise.reject({
        kind: 'unsupported',
        message: 'this lockbox is not unlocked on this device; switch to it once to unlock it'
      })
    )
    await openMenu()
    await userEvent.click(screen.getByTestId('move-entry-button'))

    await userEvent.click(await screen.findByTestId('transfer-target-home'))

    expect(await screen.findByTestId('transfer-error')).toHaveTextContent(
      'this lockbox is not unlocked on this device'
    )
    expect(screen.getByTestId('transfer-target-work')).toBeEnabled()
  })

  it('copies a batch from the bar, and the originals stay', async () => {
    render(<Main />)
    await screen.findAllByTestId('entry-item')
    act(() => useVault.setState({ picked: new Set(['l1', 'l2']), currentId: 'l2' }))

    await userEvent.click(await screen.findByTestId('batch-more'))
    await userEvent.click(screen.getByTestId('batch-copy'))
    const dialog = await screen.findByTestId('transfer-dialog')
    expect(within(dialog).getByText('2 items')).toBeInTheDocument()
    await userEvent.click(within(dialog).getByTestId('transfer-target-home'))

    await waitFor(() => expect(screen.queryByTestId('transfer-dialog')).not.toBeInTheDocument())
    const [copied] = calls('entries_copy')
    expect(copied.workspaceId).toBe('home')
    expect([...(copied.ids as string[])].sort()).toEqual(['l1', 'l2'])
    expect(useVault.getState().items).toHaveLength(2)
    expect(screen.getByText('Copied to Home.')).toBeInTheDocument()
  })
})

describe('on the phone', () => {
  beforeEach(() => setLayout('compact'))

  it('moves an item from its screen’s menu', async () => {
    render(<Main />)
    await userEvent.click(await screen.findByText('Mailbox'))
    await userEvent.click(await screen.findByTestId('more-actions-button'))
    await userEvent.click(screen.getByTestId('move-entry-button'))

    await userEvent.click(await screen.findByTestId('transfer-target-work'))

    await waitFor(() => expect(calls('entries_move')).toEqual([{ ids: ['l2'], workspaceId: 'work' }]))
    await waitFor(() => expect(screen.queryByTestId('compact-back')).not.toBeInTheDocument())
  })

  it('lists the other lockboxes’ matches under the search', async () => {
    render(<Main />)
    await search('bank')

    expect(await screen.findByTestId('other-lockbox-work')).toHaveTextContent('Bank of Work')
  })
})
