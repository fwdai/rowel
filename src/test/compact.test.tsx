import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import { changeLocale } from '@/i18n'
import AuthShell from '@/components/elements/AuthShell'
import Frame, { FrameProvider } from '@/components/elements/Frame'
import Sheet from '@/components/elements/Sheet'
import type { Entry } from '@/api/types'
import { type Audit } from '@/api/tools'
import {
  useApp,
  useUi,
  useVault,
  selectCurrent,
  editEntry,
  fileOpened,
  focusSearch,
  initialApp,
  lockSettings,
  openPalette,
  openSettings,
  openAddPicker,
  openGenerator,
  setCurrentEntry,
  setEntries,
  setRemoteVaults,
  setSyncStatus,
  setView,
  startEntry
} from '@/store'
import { withEntries, loginEntry, loginMeta, seedApp } from './utils'
import { setLayout } from './layout'
import { calls, mockCommand } from './ipc'
import { exchangeBackend } from './exchange'

const seed = () =>
  withEntries([loginMeta({ id: 'l1', title: 'Google' }), loginMeta({ id: 'l2', title: 'Airbnb' })])

const audit: Audit = {
  l1: { score: 0, isWeak: true, isRepeating: false, breached: false },
  l2: { score: 2, isWeak: false, isRepeating: true, breached: false }
}

// The form's inputs carry names rather than testids, as the wide suite's do.
const titleInput = () => document.querySelector<HTMLInputElement>('input[name="title"]')!
const field = (name: string) => document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!

// Edit is under the read screen's one menu, not a button of its own.
const openEdit = async () => {
  await userEvent.click(screen.getByTestId('more-actions-button'))
  await userEvent.click(screen.getByTestId('edit-entry-button'))
}

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('generate_password', () => 'Generated123!')
  setLayout('compact')
})

describe('compact shell', () => {
  it('replaces the rail with a tab bar, puts add in its centre and tags in the list header', () => {
    seed()
    render(<Main />)

    expect(screen.getByTestId('compact-shell')).toBeInTheDocument()
    expect(screen.getByTestId('tab-bar')).toBeInTheDocument()
    expect(screen.queryByTestId('view-items')).not.toBeInTheDocument()
    // The verb rests in the bar's notch, in the thumb's spot — beside the bar
    // in the tree, since the bar is masked around it. The header keeps only
    // the controls that narrow the list under it.
    expect(screen.getByTestId('add-entry-button')).toBeInTheDocument()
    expect(screen.getByTestId('tab-bar')).not.toContainElement(
      screen.getByTestId('add-entry-button')
    )
    expect(screen.getByTestId('tags-button')).toBeInTheDocument()
  })

  // Sort keeps the title row's corner, as on the desktop; the tag filter
  // narrows the list the way the query does, so it is set into the search
  // field's end — its own control, not part of the query.
  it('puts sort in the title row and the tag filter in the search field', async () => {
    seed()
    render(<Main />)

    const field = screen.getByTestId('search-input').parentElement!
    expect(field).toContainElement(screen.getByTestId('tags-button'))
    expect(field).not.toContainElement(screen.getByTestId('sort-menu'))

    await userEvent.click(screen.getByTestId('tags-button'))
    expect(screen.getByTestId('tags-empty')).toBeInTheDocument()
    expect(screen.getByTestId('search-input')).toHaveValue('')
  })

  it('pushes the detail screen on select and comes back from it', async () => {
    mockCommand('reveal_entry', () => loginEntry({ id: 'l1', title: 'Google' }))
    seed()
    render(<Main />)

    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
    expect(screen.queryByTestId('compact-back')).not.toBeInTheDocument()

    await userEvent.click(screen.getByText('Google'))
    expect(screen.getByRole('heading', { name: 'Google' })).toBeInTheDocument()
    // The way back is named after where it goes, iOS-style — the list root's
    // own title, from the same hook the list root draws it with.
    expect(screen.getByTestId('compact-back')).toHaveTextContent('All Items')
    // The list and its tab bar stay under it — there to come back to, and in
    // view under an edge swipe — but inert: nothing on them can be tapped,
    // focused or read out while the entry is up. (jsdom implements no `inert`
    // semantics, so the attribute itself is the assertion.)
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
    expect(screen.getByTestId('tab-bar').closest('[inert]')).not.toBeNull()
    expect(screen.getByTestId('entry-screen').closest('[inert]')).toBeNull()
    // The corner holds one control: the star sits by the entry's name, and
    // Edit waits under the menu.
    expect(screen.getByTestId('favorite-toggle')).toBeInTheDocument()
    expect(screen.queryByTestId('edit-entry-button')).not.toBeInTheDocument()
    await userEvent.click(screen.getByTestId('more-actions-button'))
    expect(screen.getByTestId('edit-entry-button')).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')

    await userEvent.click(screen.getByTestId('compact-back'))
    expect(useVault.getState().currentId).toBeNull()
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
    expect(screen.getByTestId('tab-bar').closest('[inert]')).toBeNull()
  })

  it('lands a new entry on the form screen, titled by its kind', async () => {
    seed()
    render(<Main />)

    await userEvent.click(screen.getByTestId('add-entry-button'))
    await userEvent.click(screen.getByTestId('add-kind-login'))

    expect(useVault.getState().creating).toBe('login')
    // Cancel · what this screen is for · Save, the iOS way round. The kind
    // names the screen because there is no entry to name it yet.
    expect(screen.getByTestId('cancel-entry-button')).toHaveTextContent('Cancel')
    expect(screen.getByRole('heading', { name: 'Add a login' })).toBeInTheDocument()
    expect(screen.getByTestId('save-entry-button')).toHaveTextContent('Save')
    // Cancel/Discard is the only exit, so a draft cannot be dropped by a stray
    // tap on a back button.
    expect(screen.queryByTestId('compact-back')).not.toBeInTheDocument()
    // The desktop's accent frame is the pane saying which mode it is in; here
    // the nav row says it.
    expect(screen.queryByTestId('entry-sheet')).not.toBeInTheDocument()
  })

  it('refuses to save an untitled draft and stays on the form', async () => {
    seed()
    render(<Main />)

    act(() => startEntry('login'))
    await userEvent.click(screen.getByTestId('save-entry-button'))

    // The title's own message plus the two rows login also requires.
    expect(screen.getAllByText('Required')).toHaveLength(3)
    expect(calls('save_entry')).toHaveLength(0)
    expect(useVault.getState().creating).toBe('login')
  })

  it('guards a dirty draft behind two presses of Cancel', async () => {
    seed()
    render(<Main />)

    act(() => startEntry('login'))
    await userEvent.type(titleInput(), 'Netflix')

    const cancel = screen.getByTestId('cancel-entry-button')
    await userEvent.click(cancel)
    // Armed, and saying so where the way out is.
    expect(cancel).toHaveTextContent('Discard changes?')
    expect(useVault.getState().creating).toBe('login')

    await userEvent.click(cancel)
    expect(useVault.getState().creating).toBeNull()
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
  })

  it('opens an existing entry seeded from its reveal, and saves it', async () => {
    mockCommand('reveal_entry', () =>
      loginEntry({ id: 'l1', title: 'Google', username: 'me@example.com' })
    )
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    await openEdit()

    expect(useVault.getState().editing).toBe(true)
    // The entry names its own form, and the draft holds the decrypted values:
    // the screen is held back until the reveal lands, so it never seeds empty.
    expect(screen.getByRole('heading', { name: 'Google' })).toBeInTheDocument()
    expect(field('username')).toHaveValue('me@example.com')
    expect(screen.queryByTestId('compact-back')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('save-entry-button'))
    expect(calls('save_entry')).toContainEqual(
      { entry: expect.objectContaining({ id: 'l1', title: 'Google', username: 'me@example.com' }) }
    )
  })

  // One screen, one reveal: the read face and the editor are two faces of
  // `Compact/Entry`, so stepping between them decrypts nothing again — which is
  // what used to blank the screen on the way into edit.
  it('shares one reveal between reading and editing an entry', async () => {
    mockCommand('reveal_entry', () =>
      loginEntry({ id: 'l1', title: 'Google', username: 'me@example.com' })
    )
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    expect(calls('reveal_entry')).toHaveLength(1)

    await openEdit()
    expect(calls('reveal_entry')).toHaveLength(1)
    // Seeded from the reveal the read screen already had, with no held frame
    // in between.
    expect(field('username')).toHaveValue('me@example.com')
  })

  it('leaves a way out of a form whose secrets never land', async () => {
    // A reveal that never settles: the editor cannot be seeded, so the screen
    // holds its frame — and has to stay leavable while it does.
    mockCommand('reveal_entry', () => new Promise<Entry>(() => {}))
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    await openEdit()

    expect(screen.getByRole('heading', { name: 'Google' })).toBeInTheDocument()
    await userEvent.click(screen.getByTestId('cancel-entry-button'))
    expect(useVault.getState().currentId).toBeNull()
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
  })

  it('holds the primary action at the bottom until the secrets are in', async () => {
    let land: (entry: Entry) => void = () => {}
    mockCommand('reveal_entry', () => new Promise<Entry>(resolve => {
        land = resolve
      }))
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    const action = screen.getByTestId('primary-action-button')
    // Nothing decrypted yet: a button that copies '' is worse than one that is
    // plainly not ready.
    expect(action).toBeDisabled()

    await act(async () => land(loginEntry({ id: 'l1', password: 'hunter2' })))
    expect(action).toBeEnabled()
    expect(action).toHaveTextContent('Copy password')

    await userEvent.click(action)
    expect(calls('copy_to_clipboard')).toContainEqual(
      { value: 'hunter2', clearAfterMs: expect.any(Number) }
    )
  })

  // The grouped list: a one-line header with nothing repeating the rows under
  // it, the code as a row with its countdown, and the dates as one meta line.
  it('lays the entry out as a grouped list', async () => {
    mockCommand('generate_otp', () => ({ code: '123456', time: 25 }))
    mockCommand('reveal_entry', () =>
      loginEntry({ id: 'l1', title: 'Google', otp: 'JBSWY3DPEHPK3PXP' })
    )
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    const code = await screen.findByTestId('entry-value-otp')
    expect(code).toHaveTextContent('123 456')
    expect(screen.getByTestId('otp-countdown')).toBeInTheDocument()
    // No "Login · host" under the title: the rows say both.
    expect(screen.queryByText(/^Login$/)).not.toBeInTheDocument()
    expect(screen.getByTestId('entry-footer')).toHaveTextContent(/Created/)
    expect(screen.getByTestId('add-tag-button')).toBeInTheDocument()
  })

  // The rows that draw their own geometry — a custom pair, an env variable —
  // follow the typed rows: the value is the copy control, and the only one.
  // Everything titled "Copy" on the screen is a value, named "<what> · Copy".
  const noCopyButtons = () => {
    for (const button of screen.getAllByTitle('Copy')) {
      expect(button).toHaveAttribute('aria-label', expect.stringMatching(/· Copy$/))
    }
  }

  it('copies a custom field from its value, with no copy button', async () => {
    mockCommand('reveal_entry', () =>
      loginEntry({ id: 'l1', extra: [{ label: 'Deployed to', value: 'fly.io' }] })
    )
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    await userEvent.click(await screen.findByTestId('entry-extra-value-0'))
    expect(calls('copy_to_clipboard')).toContainEqual(
      { value: 'fly.io', clearAfterMs: expect.any(Number) }
    )
    noCopyButtons()
  })

  it('copies an env variable from its value, with no copy button', async () => {
    mockCommand('reveal_entry', () => ({
      id: 'e1',
      type: 'env',
      title: 'api',
      body: 'PORT=3000\n',
      fileName: '',
      note: '',
      tags: [],
      createdAt: '2024-01-01T00:00:00.000Z',
      updatedAt: '2024-01-01T00:00:00.000Z'
    }))
    withEntries([loginMeta({ id: 'e1', type: 'env', title: 'api', urlHost: undefined })])
    render(<Main />)

    await userEvent.click(screen.getByTestId('entry-item'))
    await userEvent.click(await screen.findByTestId('env-value-0'))
    expect(calls('copy_to_clipboard')).toContainEqual(
      { value: '3000', clearAfterMs: expect.any(Number) }
    )
    noCopyButtons()
  })

  // ⌘F with an entry up asks for a caret the list cannot take yet — it is
  // inert under the entry — so the request waits, and lands the moment the
  // list is back. Before the list stayed mounted, mounting it was what applied
  // the request; now nothing remounts, so the field has to notice the uncover.
  it('lands a search request made under an entry once the list is back', async () => {
    mockCommand('reveal_entry', () => loginEntry({ id: 'l1' }))
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    const input = screen.getByTestId('search-input')
    act(() => focusSearch())
    expect(input).not.toHaveFocus()

    await userEvent.click(screen.getByTestId('compact-back'))
    expect(input).toHaveFocus()
  })

  it('copies a field value when the value itself is tapped', async () => {
    mockCommand('reveal_entry', () => loginEntry({ id: 'l1', username: 'copyme' }))
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    await userEvent.click(await screen.findByTestId('entry-value-username'))

    expect(calls('copy_to_clipboard')).toContainEqual(
      { value: 'copyme', clearAfterMs: expect.any(Number) }
    )
  })

  it('switches view from the tab bar', async () => {
    seed()
    render(<Main />)

    await userEvent.click(screen.getByTestId('tab-favorites'))
    expect(useUi.getState().view).toBe('favorites')
    expect(screen.getByTestId('list-title')).toHaveTextContent('Favorites')

    await userEvent.click(screen.getByTestId('tab-items'))
    expect(useUi.getState().view).toBe('items')
  })

  it('slides one lens to the selected tab and parks it for a view with no tab', async () => {
    seed()
    render(<Main />)
    const lens = screen.getByTestId('tab-lens')

    // Five slots, the third empty under the Add disc: the lens is moved by
    // whole slots, so favorites is one over and settings four.
    expect(lens.style.transform).toBe('translateX(0%)')
    await userEvent.click(screen.getByTestId('tab-favorites'))
    expect(lens.style.transform).toBe('translateX(100%)')
    await userEvent.click(screen.getByTestId('tab-settings'))
    expect(lens.style.transform).toBe('translateX(400%)')

    // The archive is a list with no tab: the lens fades where it stands —
    // still under Settings — instead of sliding to a tab that is not selected
    // while it goes.
    await userEvent.click(screen.getByTestId('settings-archive'))
    expect(lens.style.transform).toBe('translateX(400%)')
    expect(lens.className).toContain('opacity-0')
    expect(screen.getByTestId('tab-items')).toHaveAttribute('aria-pressed', 'false')

    // Picking a tab again lights it from where the lens was parked.
    await userEvent.click(screen.getByTestId('tab-items'))
    expect(lens.style.transform).toBe('translateX(0%)')
    expect(lens.className).not.toContain('opacity-0')
  })

  it('carries four tabs and keeps the archive in settings', async () => {
    seed()
    render(<Main />)

    expect(screen.getByTestId('tab-bar').querySelectorAll('button')).toHaveLength(4)
    expect(screen.queryByTestId('tab-archive')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('tab-settings'))
    await userEvent.click(screen.getByTestId('settings-archive'))

    expect(useUi.getState().view).toBe('archive')
    expect(useUi.getState().settings).toBe(false)
    expect(screen.getByTestId('list-title')).toHaveTextContent('Archive')
  })

  it('leaves the settings root when a list tab is tapped', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    expect(screen.queryByTestId('entry-item')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('tab-items'))
    expect(useUi.getState().settings).toBe(false)
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
  })

  it('opens the generator and settings from the tab bar', async () => {
    seed()
    render(<Main />)

    await userEvent.click(screen.getByTestId('tab-generator'))
    // A root screen rather than the sheet it used to be: no dialog, and the bar
    // it was opened from is still up.
    expect(screen.getByTestId('generator-screen')).toBeInTheDocument()
    expect(screen.queryByTestId('generator-dialog')).not.toBeInTheDocument()
    expect(screen.getByTestId('tab-generator')).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByTestId('tab-bar')).toBeInTheDocument()

    await userEvent.click(screen.getByTestId('tab-settings'))
    expect(useUi.getState().settings).toBe(true)
    // The two non-list roots are one slot: taking it closes the other.
    expect(useUi.getState().generator.open).toBe(false)
    expect(screen.queryByTestId('generator-screen')).not.toBeInTheDocument()
    // A root screen, with the bar still up: the tab bar is the way out of it.
    expect(screen.getByTestId('settings-nav-security')).toBeInTheDocument()
    expect(screen.getByTestId('tab-bar')).toBeInTheDocument()
  })

  it('generates and copies from the generator root, and leaves it by tab', async () => {
    seed()
    render(<Main />)

    await userEvent.click(screen.getByTestId('tab-generator'))
    expect(await screen.findByText('Generated123!')).toBeInTheDocument()

    // The bottom button is what the desktop card calls its confirm, in the
    // thumb's half of the screen.
    const use = screen.getByTestId('generator-use-button')
    expect(use).toHaveTextContent('Use & copy')
    await userEvent.click(use)
    expect(calls('copy_to_clipboard')).toContainEqual(
      { value: 'Generated123!', clearAfterMs: expect.any(Number) }
    )
    // Confirming is not leaving: a tab root is left through the tab bar.
    expect(screen.getByTestId('generator-screen')).toBeInTheDocument()

    await userEvent.click(screen.getByTestId('tab-items'))
    expect(useUi.getState().generator.open).toBe(false)
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
  })

  // A root opened over a selection has to be the screen, or ⌘G with a row on
  // the detail sets `generator.open` and nothing visible happens.
  it('puts a root opened over a selected entry in front of it', async () => {
    mockCommand('reveal_entry', () => loginEntry({ id: 'l1', title: 'Google' }))
    seed()
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    expect(screen.getByTestId('compact-back')).toBeInTheDocument()

    act(() => openGenerator())
    expect(screen.getByTestId('generator-screen')).toBeInTheDocument()
    expect(screen.queryByTestId('compact-back')).not.toBeInTheDocument()
    // A root, so the bar it is left by is back up.
    expect(screen.getByTestId('tab-bar')).toBeInTheDocument()

    act(() => openSettings())
    expect(screen.getByTestId('settings-nav-security')).toBeInTheDocument()
  })

  // The one thing that still outranks a root: a draft has unsaved work on it.
  it('keeps the form in front of a root opened under it', async () => {
    seed()
    render(<Main />)

    act(() => startEntry('login'))
    act(() => openSettings())
    expect(screen.getByTestId('save-entry-button')).toBeInTheDocument()
    // The root opened is there under the form, but out of reach.
    expect(screen.getByTestId('settings-nav-security').closest('[inert]')).not.toBeNull()
    expect(screen.getByTestId('save-entry-button').closest('[inert]')).toBeNull()
  })

  it('shows the Health report under the rows on the health view', async () => {
    withEntries([loginMeta({ id: 'l1' }), loginMeta({ id: 'l2', title: 'Airbnb' })], audit)
    render(<Main />)

    act(() => setView('health'))
    // The list root is the only pane, so it carries what the wide shell puts
    // in its detail pane: the report under the rows, not just the rows — and
    // outside the listbox, so its buttons are not options.
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
    const report = screen.getByTestId('health-report')
    expect(report.closest('[role="listbox"]')).toBeNull()
    expect(screen.getByTestId('health-issue-weak-count')).toHaveTextContent('1')
    expect(screen.queryByTestId('search-input')).not.toBeInTheDocument()

    // The filter spans the root, and narrows the rows as on the desktop.
    await userEvent.click(screen.getByTestId('health-filter-weak'))
    expect(screen.getAllByTestId('entry-item')).toHaveLength(1)

    // A row pushes the entry, as from any list.
    await userEvent.click(screen.getAllByTestId('entry-item')[0])
    expect(screen.getByTestId('compact-back')).toBeInTheDocument()
  })

  // The read screen's body is the desktop's, so the banner comes with it — and,
  // drawn from the metadata and the audit, is there before the secrets are.
  it('says what is wrong with an item’s password on its screen, before the reveal lands', async () => {
    mockCommand('reveal_entry', () => new Promise(() => {}))
    withEntries([loginMeta({ id: 'l1' }), loginMeta({ id: 'l2', title: 'Airbnb' })], audit)
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    const banner = within(screen.getByTestId('entry-screen')).getByTestId('entry-issues')
    expect(banner).toHaveAccessibleName('Password issues')
    expect(within(banner).getByTestId('entry-issue-weak')).toHaveTextContent('Weak')
    expect(within(banner).getByTestId('entry-issue-generate')).toBeInTheDocument()
    // Where to change it is in the secrets, so that one waits for them.
    expect(within(banner).queryByTestId('entry-issue-website')).not.toBeInTheDocument()
  })

  it('raises the form with the generator over it from the banner', async () => {
    mockCommand('reveal_entry', () => loginEntry({ id: 'l1', title: 'Google' }))
    withEntries([loginMeta({ id: 'l1' }), loginMeta({ id: 'l2', title: 'Airbnb' })], audit)
    render(<Main />)

    await userEvent.click(screen.getByText('Google'))
    expect(await screen.findByTestId('entry-issue-website')).toBeInTheDocument()
    await userEvent.click(screen.getByTestId('entry-issue-generate'))

    expect(await screen.findByTestId('save-entry-button')).toBeInTheDocument()
    expect(await screen.findByTestId('generator-dialog')).toBeInTheDocument()
    await screen.findByText('Generated123!')
    await userEvent.click(screen.getByTestId('generator-use-button'))
    await waitFor(() => expect(field('password').value).toBe('Generated123!'))
  })

  it('pushes a settings section and comes back to the root', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    // Every section is a row, in the desktop nav's order.
    // A narrow desktop window, so Browser extension is among them.
    expect(screen.getAllByTestId(/^settings-nav-/)).toHaveLength(8)

    await userEvent.click(screen.getByTestId('settings-nav-security'))
    expect(screen.getByRole('heading', { name: 'Security' })).toBeInTheDocument()
    // One level deep, not a modal: the tab bar is still there, and so is the
    // root under the pane — inert until the pane is popped.
    expect(screen.getByTestId('tab-bar')).toBeInTheDocument()
    expect(screen.getByTestId('tab-bar').closest('[inert]')).toBeNull()
    expect(screen.getByTestId('settings-nav-security').closest('[inert]')).not.toBeNull()

    await userEvent.click(screen.getByTestId('settings-back'))
    expect(screen.getByTestId('settings-nav-security').closest('[inert]')).toBeNull()
  })

  // A section body that sends the user elsewhere (the export pane's "save a
  // backup instead") has to move this shell's pushed pane, not the modal's
  // remembered section, which nothing on a phone is showing.
  it('follows the export pane’s backup link to the backup page', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-import'))
    await userEvent.click(screen.getByTestId('settings-io-export'))
    await userEvent.click(screen.getByTestId('settings-export-backup-link'))
    // The backup's page, pushed over the Sync pane it belongs to.
    const page = screen.getByTestId('settings-subpage')
    expect(within(page).getByRole('heading', { name: 'Back up the vault' })).toBeInTheDocument()
    expect(screen.getByTestId('settings-subpage-back')).toHaveTextContent('Sync & backup')
  })

  // The backup page is the same list on the phone, pushed over the overview
  // that says where backups stand: a row per lockbox, each unfolding its own
  // form inside itself rather than in a sheet.
  it('pushes the backup page with a row per lockbox to save', async () => {
    seed()
    seedApp({
      workspaces: [
        { id: 'default', name: null, backedUpAt: '2024-01-15T12:00:00.000Z' },
        { id: 'w2', name: 'Work' }
      ],
      activeWorkspace: 'default'
    })
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-sync'))
    expect(screen.getByTestId('settings-sync-open-backup-status')).toHaveTextContent(
      'Some lockboxes never saved'
    )
    await userEvent.click(screen.getByTestId('settings-sync-open-backup'))

    const page = screen.getByTestId('settings-subpage')
    expect(screen.getByTestId('settings-subpage-back')).toHaveTextContent('Sync & backup')
    const work = within(page).getByTestId('settings-backup-row-w2')
    expect(within(page).getByTestId('settings-backup-row-default')).toHaveTextContent(
      'Last saved 01/15/2024'
    )
    await userEvent.click(within(work).getByTestId('settings-backup-row-w2-toggle'))
    expect(within(work).getByLabelText('Master password')).toBeInTheDocument()
  })

  // Sync & backup is an overview whose rows push a page each: root, section,
  // page, with each Back naming the screen under it.
  it('drills from the Sync overview into a page and back out', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-sync'))
    await userEvent.click(screen.getByTestId('settings-sync-open-cloud'))

    const page = screen.getByTestId('settings-subpage')
    expect(within(page).getByRole('heading', { name: 'Your cloud storage' })).toBeInTheDocument()
    expect(within(page).getByTestId('settings-providers')).toBeInTheDocument()
    // The overview stays under it, out of reach until the page is popped.
    expect(screen.getByTestId('settings-sync-open-cloud').closest('[inert]')).not.toBeNull()

    await userEvent.click(screen.getByTestId('settings-subpage-back'))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    expect(screen.getByTestId('settings-sync-open-cloud').closest('[inert]')).toBeNull()
  })

  // The cloud page's list is the same on the phone, each row's standing under
  // its name; a lockbox not on this device leads out of the pushed page to the
  // Lockboxes pane, where it is restored.
  it('lists the lockboxes beside the account, and leads one not here to Lockboxes', async () => {
    seedApp({
      workspaces: [
        { id: 'default', name: null },
        { id: 'w2', name: 'Scratch', synced: false }
      ],
      activeWorkspace: 'default'
    })
    seed()
    setSyncStatus({ ...initialApp.sync, configured: true, provider: 'googleDrive' })
    setRemoteVaults([
      {
        id: 'drive-file-1',
        name: 'cafe.rowel',
        vaultId: 'cafe',
        size: 64_512,
        modifiedTime: '2024-01-01T00:00:00.000Z',
        provider: 'googleDrive'
      }
    ])
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-sync'))
    await userEvent.click(screen.getByTestId('settings-sync-open-cloud'))

    const list = within(screen.getByTestId('settings-subpage')).getByTestId(
      'settings-cloud-lockboxes'
    )
    expect(within(list).getByTestId('settings-cloud-lockbox-default')).toHaveTextContent('Open now')
    expect(within(list).getByTestId('settings-cloud-lockbox-w2-status')).toHaveTextContent(
      'This device'
    )

    await userEvent.click(within(list).getByTestId('settings-cloud-remote-drive-file-1'))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()
    expect(screen.getByTestId('workspace-remote-row')).toBeInTheDocument()
    // One level deep again: the section's own Back, to the settings root.
    expect(screen.getByTestId('settings-back').closest('[inert]')).toBeNull()
  })

  // The pane's section is local state, so the store's guard on the wide
  // modal's close and nav does not reach it by itself — the Back has to honour
  // the same lock, or a restore from Drive could be walked away from here
  // (and would finish behind the user's back) while the desktop refuses it.
  it('holds a locked settings section against Back and the tab bar', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()

    act(() => lockSettings(true))
    expect(screen.getByTestId('settings-back')).toBeDisabled()
    await userEvent.click(screen.getByTestId('settings-back'))
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()
    // Leaving Settings from the tab bar goes through the guarded `closeSettings`.
    await userEvent.click(screen.getByTestId('tab-items'))
    expect(useUi.getState().settings).toBe(true)
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()

    act(() => lockSettings(false))
    await userEvent.click(screen.getByTestId('settings-back'))
    expect(screen.getByTestId('settings-nav-workspaces')).toBeInTheDocument()
  })

  it('pushes a sub-page over its section, named after it, and comes back', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    // The Add row's menu is no screen of its own: nothing is pushed for it.
    await userEvent.click(screen.getByTestId('workspace-add-row'))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    await userEvent.click(screen.getByTestId('workspace-new-row'))

    expect(screen.getByRole('heading', { name: 'New lockbox' })).toBeInTheDocument()
    expect(screen.getByTestId('settings-subpage-back')).toHaveTextContent('Lockboxes')
    // The section stays under its sub-page, inert, as the root stays under it.
    expect(screen.getByTestId('settings-back').closest('[inert]')).not.toBeNull()
    expect(screen.getByTestId('settings-subpage-back').closest('[inert]')).toBeNull()

    await userEvent.click(screen.getByTestId('settings-subpage-back'))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()
    expect(screen.getByTestId('settings-back').closest('[inert]')).toBeNull()
  })

  // Restoring from a cloud account is a page under Lockboxes too, its sign-in
  // there rather than on the section's own screen.
  it('pushes the restore page from the Add row’s menu', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    expect(screen.queryAllByTestId(/^workspace-restore-.+-connect$/)).toHaveLength(0)
    await userEvent.click(screen.getByTestId('workspace-add-row'))
    await userEvent.click(screen.getByTestId('workspace-restore-open'))

    const page = screen.getByTestId('settings-subpage')
    expect(
      within(page).getByRole('heading', { name: 'Restore from a cloud account' })
    ).toBeInTheDocument()
    expect(within(page).getByTestId('workspace-restore-drive-connect')).toBeInTheDocument()
    expect(screen.getByTestId('settings-subpage-back')).toHaveTextContent('Lockboxes')

    await userEvent.click(screen.getByTestId('settings-subpage-back'))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()
  })

  // The overview's restore row pushes the restore page over the Sync pane: the
  // pane stays Sync & backup's, Back is named after it, and the picked file
  // and the form are drawn as on the wide shell.
  it('pushes the restore page over the Sync pane it was asked from', async () => {
    mockCommand('pick_file', () => '/tmp/Rowel backup 2026-11-20.rowel')
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-sync'))
    await userEvent.click(screen.getByTestId('settings-sync-open-restore'))

    const page = screen.getByTestId('settings-subpage')
    expect(within(page).getByRole('heading', { name: 'Restore from a backup' })).toBeInTheDocument()
    expect(screen.getByTestId('settings-subpage-back')).toHaveTextContent('Sync & backup')
    await userEvent.click(within(page).getByTestId('workspace-backup-pick'))
    expect(within(page).getByTestId('workspace-backup-file')).toHaveTextContent(
      'Rowel backup 2026-11-20.rowel'
    )
    expect(within(page).getByTestId('workspace-backup-password')).toBeInTheDocument()

    await userEvent.click(screen.getByTestId('settings-subpage-back'))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Sync & backup' })).toBeInTheDocument()
  })

  // The Import pane stays mounted under the restore page here, so it could
  // take a second opened file out of sight. It leaves the file waiting while
  // it is covered: the page steps aside for it, at once or — when a restore
  // holds Settings — once the lock is released, and only then is it taken.
  it('steps the restore page aside for another opened backup, after a lock', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-import'))
    act(() => fileOpened('/tmp/Rowel backup 2026-09-15.rowel'))
    await userEvent.click(await screen.findByTestId('import-rowel-restore'))
    const page = screen.getByTestId('settings-subpage')
    expect(within(page).getByTestId('workspace-backup-file')).toHaveTextContent('2026-09-15')

    act(() => lockSettings(true))
    act(() => fileOpened('/tmp/Rowel backup 2026-10-01.rowel'))
    expect(within(page).getByTestId('workspace-backup-file')).toHaveTextContent('2026-09-15')
    expect(useApp.getState().openedFile).toBe('/tmp/Rowel backup 2026-10-01.rowel')

    act(() => lockSettings(false))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    expect(await screen.findByText('Rowel backup 2026-10-01.rowel')).toBeInTheDocument()
    expect(useApp.getState().openedFile).toBeNull()

    // With nothing holding Settings, the page steps aside at once.
    await userEvent.click(screen.getByTestId('import-rowel-restore'))
    act(() => fileOpened('/tmp/Rowel backup 2026-10-09.rowel'))
    expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument()
    expect(await screen.findByText('Rowel backup 2026-10-09.rowel')).toBeInTheDocument()
  })

  // A section asked for by name is a move from outside this screen, which
  // holds its own "root or pane": it goes to that section's pane, once, from
  // the root or from another pane, and Back still leaves it.
  it('goes to a section it is asked for by name', async () => {
    seed()
    render(<Main />)

    act(() => openSettings('security'))
    expect(screen.getByTestId('settings-pane')).toContainElement(
      screen.getByTestId('settings-back')
    )
    expect(screen.getByTestId('settings-nav-security').closest('[inert]')).not.toBeNull()
    expect(useUi.getState().settingsRequest).toBeNull()

    await userEvent.click(screen.getByTestId('settings-back'))
    expect(screen.getByTestId('settings-nav-security').closest('[inert]')).toBeNull()

    // Asked while a pane is showing, and while a lock holds the screen: the
    // ask waits for the lock, as on the wide shell.
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    act(() => lockSettings(true))
    act(() => openSettings('import'))
    expect(screen.queryByTestId('import-dropzone')).not.toBeInTheDocument()
    act(() => lockSettings(false))
    expect(await screen.findByTestId('import-dropzone')).toBeInTheDocument()
  })

  // Opened without a section, it is the tab root, wherever a request last led.
  it('opens on the root when no section is asked for', async () => {
    seed()
    render(<Main />)

    act(() => openSettings('security'))
    await userEvent.click(screen.getByTestId('tab-items'))
    expect(useUi.getState().settings).toBe(false)
    act(() => openSettings())

    expect(screen.queryByTestId('settings-pane')).not.toBeInTheDocument()
    expect(screen.getByTestId('settings-nav-security').closest('[inert]')).toBeNull()
  })

  // What another app hands over is Import's to take: on the phone, where it
  // arrives, that ask lands on Import's pane with the preview under way.
  it('lands a transfer from another app on the Import pane', async () => {
    const backend = exchangeBackend()
    seed()
    render(<Main />)

    act(() => void backend.arrive(2))

    expect(useUi.getState().settings).toBe(true)
    const result = await screen.findByTestId('import-result')
    expect(screen.getByTestId('settings-pane')).toContainElement(result)
    await waitFor(() => expect(result).toHaveTextContent('Ready to import: 2'))
    expect(calls('import_exchange')).toEqual([{ arrival: 1, dryRun: true }])

    // Back leaves it, and it is not pulled back: the transfer has been shown.
    await userEvent.click(screen.getByTestId('settings-back'))
    expect(screen.getByTestId('settings-nav-import').closest('[inert]')).toBeNull()

    // A newer one arrives while another pane is showing.
    await userEvent.click(screen.getByTestId('settings-nav-security'))
    act(() => void backend.arrive(5))
    await waitFor(() =>
      expect(screen.getByTestId('import-result')).toHaveTextContent('Ready to import: 5')
    )
    expect(screen.getByTestId('settings-pane')).toContainElement(
      screen.getByTestId('import-result')
    )
  })

  // A pushed screen's title has the row to itself, so it is said in full
  // rather than cut to fit — on the section's pane and on a page pushed over
  // it alike, which is where a translated title runs longest.
  it('names a pushed settings screen in full, however long its title', async () => {
    seed()
    render(<Main />)
    await act(() => changeLocale('de-DE'))
    try {
      act(() => openSettings())
      await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
      const section = screen.getByRole('heading', { name: 'Schließfächer' })
      await userEvent.click(screen.getByTestId('workspace-add-row'))
      await userEvent.click(screen.getByTestId('workspace-restore-open'))
      const page = within(screen.getByTestId('settings-subpage')).getByRole('heading', {
        name: 'Aus einem Cloud-Konto wiederherstellen'
      })

      for (const heading of [section, page]) {
        expect(heading).not.toHaveClass('truncate')
        expect(heading).toHaveClass('break-words')
      }
    } finally {
      await act(() => changeLocale('en-US'))
    }
  })

  // The sub-page's action is the slab every pushed screen puts where a thumb
  // is, not the desktop's bar: Back is the Cancel, and the hint goes with it.
  it('puts a sub-page action at the bottom edge, dimmed until the form is ready', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    await userEvent.click(screen.getByTestId('workspace-add-row'))
    await userEvent.click(screen.getByTestId('workspace-new-row'))

    const create = screen.getByTestId('workspace-create')
    expect(create).toBeDisabled()
    expect(create).toHaveClass('absolute')
    expect(screen.queryByTestId('settings-subpage-cancel')).not.toBeInTheDocument()
    expect(screen.queryByTestId('settings-subpage-hint')).not.toBeInTheDocument()

    await userEvent.type(screen.getByTestId('workspace-new-name'), 'Work')
    await userEvent.type(screen.getByTestId('workspace-new-password'), 'pass')
    expect(create).toBeEnabled()
  })

  // The chip's default is the wide modal's section state, which a pushed pane
  // does not read — on this shell it navigates the way the rows do.
  it('opens the Sync pane from the sync chip on the settings root', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('sync-indicator'))

    expect(screen.getByTestId('settings-back')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Sync & backup' })).toBeInTheDocument()
  })

  it('locks the vault from the settings root', async () => {
    seed()
    render(<Main />)

    act(() => openSettings())
    await userEvent.click(screen.getByTestId('lock-vault-button'))

    expect(calls('lock')).toHaveLength(1)
  })

  it('shows the empty-vault hero on the one pane it has', () => {
    withEntries([])
    render(<Main />)

    expect(screen.getAllByText('Your vault is empty')).toHaveLength(1)
  })

  it('leaves the command palette out', () => {
    seed()
    render(<Main />)

    act(() => openPalette())
    expect(screen.queryByPlaceholderText('Run a command')).not.toBeInTheDocument()
  })
})

describe('overlay frames', () => {
  it('makes settings a screen on compact and the modal on wide', () => {
    seed()
    const { unmount } = render(<Main />)
    act(() => openSettings())
    // A tab root rather than an overlay: no sheet over the list, and the
    // sections it navigates are in the shell itself.
    expect(screen.queryByTestId('settings-modal')).not.toBeInTheDocument()
    expect(screen.getByTestId('compact-shell')).toContainElement(
      screen.getByTestId('settings-nav-security')
    )
    unmount()

    setLayout('wide')
    seed()
    render(<Main />)
    act(() => openSettings())
    expect(screen.getByTestId('settings-modal')).not.toHaveAttribute('data-frame')
  })

  // `fit="content"`: the picker is short, so the phone answers it from the
  // bottom edge instead of giving it a page.
  it('gives the add picker a bottom sheet on compact and the card on wide', () => {
    seed()
    const { unmount } = render(<Main />)
    act(() => openAddPicker())
    expect(screen.getByTestId('add-secret-modal')).toHaveAttribute('data-frame', 'bottom-sheet')
    unmount()

    setLayout('wide')
    seed()
    render(<Main />)
    act(() => openAddPicker())
    expect(screen.getByTestId('add-secret-modal')).not.toHaveAttribute('data-frame')
  })

  // No close icon on a bottom sheet: a screen reader gets a Close control in
  // the grabber row, everyone else pulls the grabber or taps the scrim.
  it('closes the bottom sheet from its screen-reader Close or a pull on the grabber', async () => {
    seed()
    render(<Main />)
    act(() => openAddPicker())
    await userEvent.click(screen.getByTestId('modal-close'))
    expect(useUi.getState().addPicker).toBe(false)

    const pull = (dy: number) => {
      const grabber = screen.getByTestId('bottom-sheet-grabber')
      grabber.setPointerCapture = () => {}
      fireEvent.pointerDown(grabber, { pointerId: 1, clientY: 100 })
      fireEvent.pointerMove(grabber, { pointerId: 1, clientY: 100 + dy })
      fireEvent.pointerUp(grabber, { pointerId: 1, clientY: 100 + dy })
    }
    act(() => openAddPicker())
    // Too short to be a flick, however quick: it springs back.
    pull(10)
    expect(useUi.getState().addPicker).toBe(true)
    pull(120)
    expect(useUi.getState().addPicker).toBe(false)
  })

  it('keeps the page sheet for the generator a password row opens', () => {
    seed()
    render(<Main />)
    // What the login form's generate action does: a full dialog with a callback
    // to fill, which needs the whole screen rather than a card off the edge.
    act(() => openGenerator(() => {}))
    const sheet = screen.getByTestId('generator-dialog')
    expect(sheet).toHaveAttribute('data-frame', 'sheet')
    // Outside the shell, like every fixed overlay: the shell carries the
    // visual-viewport translate, so a `fixed` child would be laid out against
    // it and take the keyboard offset a second time.
    expect(screen.getByTestId('compact-shell')).not.toContainElement(sheet)
  })

  it('makes the standalone generator a screen on compact and the card on wide', () => {
    seed()
    const { unmount } = render(<Main />)
    act(() => openGenerator())
    // Nothing is waiting for the value, so there is nothing to overlay: it is a
    // tab root of its own.
    expect(screen.queryByTestId('generator-dialog')).not.toBeInTheDocument()
    expect(screen.getByTestId('compact-shell')).toContainElement(
      screen.getByTestId('generator-screen')
    )
    unmount()

    setLayout('wide')
    seed()
    render(<Main />)
    act(() => openGenerator())
    const card = screen.getByTestId('generator-dialog')
    expect(card).not.toHaveAttribute('data-frame')
    // The e2e suite and the dialogs' own topmost check (`useDialogFocus`,
    // `Generator/useDialogKeys`) both read the card off the DOM.
    expect(card).toHaveAttribute('role', 'dialog')
    expect(card).toHaveAttribute('aria-labelledby', 'generator-title')
  })
})

// A sync merge replaces the list wholesale, and the selection is re-resolved
// against it. Losing the selection has to end the edit of it too: the compact
// form is a whole screen, and one with no subject is a blank one with no exit.
describe('entries slice', () => {
  it('ends an edit when the row being edited falls out of the list', () => {
    withEntries([loginMeta({ id: 'l1' }), loginMeta({ id: 'l2', title: 'Airbnb' })])
    setCurrentEntry('l1')
    editEntry()
    expect(useVault.getState().editing).toBe(true)

    setEntries([loginMeta({ id: 'l2', title: 'Airbnb' })])
    expect(useVault.getState().currentId).toBeNull()
    expect(useVault.getState().editing).toBe(false)
  })

  it('keeps the edit when the row survives the merge', () => {
    withEntries([loginMeta({ id: 'l1' })])
    setCurrentEntry('l1')
    editEntry()

    setEntries([loginMeta({ id: 'l1', title: 'Google Mail' })])
    expect(selectCurrent(useVault.getState())?.title).toBe('Google Mail')
    expect(useVault.getState().editing).toBe(true)
  })
})

// The frame a dialog gets is context, not a layout question it asks itself.
describe('swipe back', () => {
  // A finger dragged in from the left edge, released after `dx`. jsdom lays
  // nothing out, so the screen is given a phone's width to measure the drag
  // against; a drag past a third of it, or short of that but faster than a
  // flick, pops.
  const swipe = (
    el: HTMLElement,
    { x = 0, dx, dy = 0 }: { x?: number; dx: number; dy?: number }
  ) => {
    el.setPointerCapture = () => {}
    el.getBoundingClientRect = () => ({ left: 0, width: 390 }) as DOMRect
    const touch = { pointerId: 1, pointerType: 'touch' }
    fireEvent.pointerDown(el, { ...touch, clientX: x, clientY: 100 })
    fireEvent.pointerMove(el, { ...touch, clientX: x + dx, clientY: 100 + dy })
    fireEvent.pointerUp(el, { ...touch, clientX: x + dx, clientY: 100 + dy })
  }

  const openEntry = async () => {
    mockCommand('reveal_entry', () => loginEntry({ id: 'l1', title: 'Google' }))
    seed()
    render(<Main />)
    await userEvent.click(screen.getByText('Google'))
    return screen.getByTestId('entry-screen')
  }

  it('pops the entry screen on a drag in from the left edge', async () => {
    const entry = await openEntry()
    swipe(entry, { dx: 200 })
    // The screen slides the rest of the way out first, then the row is dropped.
    expect(useVault.getState().currentId).toBe('l1')
    await waitFor(() => expect(useVault.getState().currentId).toBeNull())
    expect(screen.getAllByTestId('entry-item')).toHaveLength(2)
  })

  // The layer under the screen — the list root, with the tab bar on it — is
  // where the finger is going: it comes along, as `--pop` (the share of the
  // width the screen has cleared; see `.stack-under`), held at rest under the
  // screen while it is up, and left to its own geometry once it is gone.
  it('brings the screen under it along, and lets it go when the pop lands', async () => {
    const entry = await openEntry()
    const under = entry.parentElement!.previousElementSibling as HTMLElement
    expect(under).toContainElement(screen.getByTestId('tab-bar'))
    expect(under).toHaveAttribute('data-covered')
    expect(under).toHaveAttribute('data-recede')

    entry.setPointerCapture = () => {}
    entry.getBoundingClientRect = () => ({ left: 0, width: 390 }) as DOMRect
    const touch = { pointerId: 1, pointerType: 'touch' }
    fireEvent.pointerDown(entry, { ...touch, clientX: 0, clientY: 100 })
    fireEvent.pointerMove(entry, { ...touch, clientX: 195, clientY: 100 })
    expect(under.style.getPropertyValue('--pop')).toBe('0.5')

    // A short drag puts both back. (Let go within the flick's minimum: jsdom's
    // events are all stamped at once, so any longer drag reads as a flick.)
    fireEvent.pointerUp(entry, { ...touch, clientX: 10, clientY: 100 })
    expect(under.style.getPropertyValue('--pop')).toBe('0')
    expect(entry.style.translate).toBe('0 0')

    swipe(entry, { dx: 200 })
    expect(under.style.getPropertyValue('--pop')).toBe('1')
    await waitFor(() => expect(useVault.getState().currentId).toBeNull())
    expect(under).not.toHaveAttribute('data-covered')
    expect(under).not.toHaveAttribute('inert')
    expect(under.style.getPropertyValue('--pop')).toBe('')
    expect(under.style.transition).toBe('')
  })

  it('springs back from a short drag, and ignores one that is not from the edge', async () => {
    const entry = await openEntry()
    swipe(entry, { dx: 10 })
    swipe(entry, { x: 120, dx: 300 })
    await act(() => new Promise(resolve => setTimeout(resolve, 200)))
    expect(useVault.getState().currentId).toBe('l1')
    expect(entry.style.translate).toBe('0 0')
  })

  // A drag that goes down first is the scroller's, however far it then drifts.
  it('leaves a scroll alone', async () => {
    const entry = await openEntry()
    swipe(entry, { dx: 200, dy: 240 })
    await act(() => new Promise(resolve => setTimeout(resolve, 200)))
    expect(useVault.getState().currentId).toBe('l1')
    expect(entry.style.translate).toBe('')
  })

  // The drag is one finger's: another landing on the edge mid-way is neither a
  // new drag nor the end of this one.
  it('belongs to the finger that started it', async () => {
    const entry = await openEntry()
    entry.setPointerCapture = () => {}
    entry.getBoundingClientRect = () => ({ left: 0, width: 390 }) as DOMRect
    fireEvent.pointerDown(entry, { pointerId: 1, pointerType: 'touch', clientX: 0, clientY: 100 })
    fireEvent.pointerMove(entry, { pointerId: 1, pointerType: 'touch', clientX: 200, clientY: 100 })
    fireEvent.pointerDown(entry, { pointerId: 2, pointerType: 'touch', clientX: 0, clientY: 300 })
    fireEvent.pointerUp(entry, { pointerId: 2, pointerType: 'touch', clientX: 0, clientY: 300 })
    expect(entry.style.translate).toBe('200px 0')
    await act(() => new Promise(resolve => setTimeout(resolve, 200)))
    expect(useVault.getState().currentId).toBe('l1')

    fireEvent.pointerUp(entry, { pointerId: 1, pointerType: 'touch', clientX: 200, clientY: 100 })
    await waitFor(() => expect(useVault.getState().currentId).toBeNull())
  })

  // A restore starting under the pane mid-swipe: the back control would refuse
  // by the time the finger lifts, so the pane comes back rather than staying
  // off the edge with the lock holding it there.
  it('puts a pane back if it is locked before the swipe lands', async () => {
    seed()
    render(<Main />)
    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    const pane = screen.getByTestId('settings-pane')
    pane.setPointerCapture = () => {}
    pane.getBoundingClientRect = () => ({ left: 0, width: 390 }) as DOMRect
    fireEvent.pointerDown(pane, { pointerId: 1, pointerType: 'touch', clientX: 0, clientY: 100 })
    fireEvent.pointerMove(pane, { pointerId: 1, pointerType: 'touch', clientX: 200, clientY: 100 })
    act(() => lockSettings(true))
    fireEvent.pointerUp(pane, { pointerId: 1, pointerType: 'touch', clientX: 200, clientY: 100 })
    await act(() => new Promise(resolve => setTimeout(resolve, 200)))
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()
    expect(pane.style.translate).toBe('0 0')
  })

  it('pops a settings pane and a sub-page, but not a locked one', async () => {
    seed()
    render(<Main />)
    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    await userEvent.click(screen.getByTestId('workspace-add-row'))
    await userEvent.click(screen.getByTestId('workspace-new-row'))

    act(() => lockSettings(true))
    swipe(screen.getByTestId('settings-subpage'), { dx: 200 })
    await act(() => new Promise(resolve => setTimeout(resolve, 200)))
    expect(screen.getByRole('heading', { name: 'New lockbox' })).toBeInTheDocument()

    act(() => lockSettings(false))
    swipe(screen.getByTestId('settings-subpage'), { dx: 200 })
    await waitFor(() => expect(screen.queryByTestId('settings-subpage')).not.toBeInTheDocument())
    expect(screen.getByRole('heading', { name: 'Lockboxes' })).toBeInTheDocument()
    swipe(screen.getByTestId('settings-pane'), { dx: 200 })
    await waitFor(() => expect(screen.getByTestId('settings-nav-workspaces')).toBeInTheDocument())
  })

  // The strip the drag starts on lies over the scroller's first points and the
  // back control's arrow, so a tap — or a mouse click, which never swipes — is
  // handed to what it covers. What is found there may be the arrow's SVG, so
  // the click has to bubble up to its button rather than be `click()`ed.
  it('lays a strip on the edge and passes a click on it to the control under', async () => {
    seed()
    render(<Main />)
    act(() => openSettings())
    await userEvent.click(screen.getByTestId('settings-nav-workspaces'))
    const pane = screen.getByTestId('settings-pane')
    const strip = within(pane).getByTestId('swipe-edge')
    expect(pane).toContainElement(strip)
    expect(strip).toHaveClass('touch-none')

    const arrow = screen.getByTestId('settings-back').querySelector('svg')!
    const found: number[][] = []
    document.elementFromPoint = (x, y) => {
      found.push([x, y, strip.style.pointerEvents === 'none' ? 1 : 0])
      return arrow
    }
    fireEvent.click(strip, { clientX: 8, clientY: 30 })
    // Looked up with the strip out of the way, and once.
    expect(found).toEqual([[8, 30, 1]])
    expect(strip.style.pointerEvents).toBe('')
    // The back control answered: the pane is gone, the root alone remains.
    await waitFor(() => expect(screen.queryByTestId('settings-pane')).not.toBeInTheDocument())
    expect(screen.getByTestId('settings-nav-workspaces')).toBeInTheDocument()
  })
})

describe('Frame', () => {
  const dialog = (
    <Frame onClose={() => {}} testid="framed">
      <button type="button">inside</button>
    </Frame>
  )

  it('is the card by default and whatever the shell provides otherwise', () => {
    const { unmount } = render(dialog)
    expect(screen.getByTestId('framed')).not.toHaveAttribute('data-frame')
    unmount()

    render(<FrameProvider value={Sheet}>{dialog}</FrameProvider>)
    expect(screen.getByTestId('framed')).toHaveAttribute('data-frame', 'sheet')
  })
})

describe('AuthShell on compact', () => {
  it('renders its column and the back affordance', () => {
    const onBack = vi.fn()
    render(
      <AuthShell onBack={onBack}>
        <div>Unlock</div>
      </AuthShell>
    )

    expect(screen.getByText('Unlock')).toBeInTheDocument()
    expect(screen.getByTestId('go-back-button')).toBeInTheDocument()
  })
})
