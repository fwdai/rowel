import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { openUrl } from '@tauri-apps/plugin-opener'
import Main from '@/components/Main'
import Show from '@/components/Main/Body/Aside/Show'
import type { Audit, AuditItem } from '@/api/tools'
import type { Entry, EntryMeta } from '@/api/types'
import {
  auditDone,
  editEntry,
  saveTags,
  setCurrentEntry,
  setEntries,
  setFilterQuery,
  setView,
  useUi,
  useVault
} from '@/store'
import { deferred, deletedMeta, loginEntry, loginMeta, withEntries } from './utils'
import { calls, mockCommand } from './ipc'
import { toEntryMeta } from './meta'

const item = (overrides: Partial<AuditItem> = {}): AuditItem => ({
  score: 4,
  isWeak: false,
  isRepeating: false,
  breached: false,
  ...overrides
})

// Mail shares its password with GitHub and Netflix, and it is also breached and
// weak; Chase leaked once; Forum is only weak and has no website; Bank is clean.
const ENTRIES: EntryMeta[] = [
  loginMeta({ id: 'mail', title: 'Mail', favorite: true }),
  loginMeta({ id: 'github', title: 'GitHub' }),
  loginMeta({ id: 'netflix', title: 'Netflix' }),
  loginMeta({ id: 'chase', title: 'Chase' }),
  loginMeta({ id: 'forum', title: 'Forum' }),
  loginMeta({ id: 'bank', title: 'Bank' })
]

const AUDIT: Audit = {
  mail: item({
    score: 1,
    isWeak: true,
    isRepeating: true,
    reuseGroup: 1,
    breached: true,
    breachCount: 3861511
  }),
  github: item({ isRepeating: true, reuseGroup: 1, breachCount: 0 }),
  netflix: item({ isRepeating: true, reuseGroup: 1, breachCount: 0 }),
  chase: item({ breached: true, breachCount: 1 }),
  forum: item({ score: 1, isWeak: true, breachCount: 0 }),
  bank: item({ breachCount: 0 })
}

const titleOf = (id: string) => ENTRIES.find(entry => entry.id === id)?.title

const open = (id: string, audit: Audit | null = AUDIT, entries = ENTRIES) => {
  withEntries(entries, audit ?? undefined)
  setCurrentEntry(id)
  return render(<Main />)
}

// A save answers with the row at a new version, as the core restamps it. Its
// stamp is from a clock behind this one's: a version is told apart, never
// ordered.
const restamped = ({ entry }: Record<string, unknown>) => ({
  ...toEntryMeta(entry as Entry),
  updatedAt: '2001-01-01T00:00:00.000Z'
})

// The rows with one of them at a new version, as a write or a merge leaves them.
const rewritten = (id: string, updatedAt = '2030-01-01T00:00:00.000Z', rows = ENTRIES) =>
  rows.map(row => (row.id === id ? { ...row, updatedAt } : row))

const banner = () => screen.queryByTestId('entry-issues')
const toggle = () => screen.findByTestId('entry-issues-toggle')
// The notice is one line until pressed; the lines and the fixes are under it.
const unfold = async () => userEvent.click(await toggle())
const siblings = () => screen.queryAllByTestId('entry-issue-sibling').map(link => link.textContent)
const field = (name: string) => document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('reveal_entry', ({ id }) =>
    loginEntry({
      id: id as string,
      title: titleOf(id as string),
      password: 'hunter2',
      website: id === 'forum' ? '' : 'https://google.com'
    })
  )
  mockCommand('save_entry', ({ entry }) => toEntryMeta(entry as Entry))
})

describe('the item’s issue banner', () => {
  it('says nothing about a clean item', async () => {
    open('bank')
    expect(await screen.findByRole('heading', { name: 'Bank' })).toBeInTheDocument()
    expect(banner()).not.toBeInTheDocument()
  })

  it('waits for the first audit, then speaks without being asked', async () => {
    open('forum', null)
    expect(await screen.findByRole('heading', { name: 'Forum' })).toBeInTheDocument()
    expect(banner()).not.toBeInTheDocument()

    act(() => auditDone(AUDIT))
    expect(banner()).toBeInTheDocument()
  })

  it('is not on an archived item', async () => {
    withEntries(ENTRIES, { ...AUDIT, d1: AUDIT.mail })
    render(<Show entry={deletedMeta()} />)
    expect(await screen.findByTestId('entry-footer')).toBeInTheDocument()
    expect(banner()).not.toBeInTheDocument()
  })

  it('stands aside while the item is edited', async () => {
    open('mail')
    expect(await screen.findByTestId('entry-issues')).toBeInTheDocument()

    act(() => editEntry())
    expect(await screen.findByTestId('entry-sheet')).toBeInTheDocument()
    expect(banner()).not.toBeInTheDocument()
  })

  it('is one line until asked, naming the issues and offering no fix', async () => {
    open('mail')
    expect(await toggle()).toHaveAttribute('aria-expanded', 'false')
    expect(
      within(screen.getByTestId('entry-issues-names'))
        .getAllByText(/./)
        .map(name => name.textContent)
    ).toEqual(['Breached', 'Reused', 'Weak'])
    expect(screen.queryByRole('listitem')).not.toBeInTheDocument()
    expect(screen.queryByTestId('entry-issue-generate')).not.toBeInTheDocument()

    await unfold()
    const pressed = await toggle()
    expect(pressed).toHaveAttribute('aria-expanded', 'true')
    expect(document.getElementById(pressed.getAttribute('aria-controls')!)).toContainElement(
      screen.getByRole('list')
    )
    expect(screen.queryByTestId('entry-issues-names')).not.toBeInTheDocument()
    expect(screen.getByTestId('entry-issue-generate')).toBeInTheDocument()

    await unfold()
    expect(screen.queryByTestId('entry-issue-generate')).not.toBeInTheDocument()
  })

  it('folds again for the next item', async () => {
    open('mail')
    await unfold()

    act(() => setCurrentEntry('chase'))
    await screen.findByRole('heading', { name: 'Chase' })
    expect(await toggle()).toHaveAttribute('aria-expanded', 'false')
    expect(screen.getByTestId('entry-issues-names')).toHaveTextContent('Breached')
  })

  it('is unfolded from the start in Health, where the issues are what the item is open for', async () => {
    withEntries(ENTRIES, AUDIT)
    setView('health')
    setCurrentEntry('mail')
    render(<Main />)

    expect(await toggle()).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByTestId('entry-issue-breached')).toBeInTheDocument()
    expect(screen.getByTestId('entry-issue-generate')).toBeInTheDocument()
  })

  it('is a labelled region with a line per issue, most urgent first, each named in words', async () => {
    open('mail')
    await unfold()
    const region = await screen.findByRole('region', { name: 'Password issues' })
    const lines = within(region).getAllByRole('listitem')
    expect(lines.map(line => line.dataset.testid)).toEqual([
      'entry-issue-breached',
      'entry-issue-reused',
      'entry-issue-weak'
    ])
    expect(lines.map(line => line.textContent)).toEqual([
      expect.stringMatching(/^Breached/),
      expect.stringMatching(/^Reused/),
      expect.stringMatching(/^Weak/)
    ])
    // Red only for a breach; the rest is a warning.
    expect(region).toHaveAttribute('data-tone', 'bad')
    expect(screen.getByTestId('entry-issue-weak')).toHaveTextContent(
      'Short or predictable enough for software to guess.'
    )
  })

  it('wears the warning tone without a breach', async () => {
    open('forum')
    await unfold()
    expect(await screen.findByTestId('entry-issues')).toHaveAttribute('data-tone', 'warn')
    expect(screen.queryByTestId('entry-issue-breached')).not.toBeInTheDocument()
  })

  it('says how often the password leaked, in the locale’s figures and the singular for one', async () => {
    open('mail')
    await unfold()
    expect(await screen.findByTestId('entry-issue-breached')).toHaveTextContent(
      'This password has appeared in data leaks 3,861,511 times. Attackers try leaked passwords first — change it now.'
    )

    act(() => auditDone({ ...AUDIT, mail: { ...AUDIT.mail, breachCount: 40 } }))
    expect(screen.getByTestId('entry-issue-breached')).toHaveTextContent(
      'appeared in data leaks 40 times.'
    )

    act(() => setCurrentEntry('chase'))
    await screen.findByRole('heading', { name: 'Chase' })
    await unfold()
    expect(screen.getByTestId('entry-issue-breached')).toHaveTextContent(
      'appeared in data leaks 1 time.'
    )
  })

  it('names the other items that share the password', async () => {
    open('mail')
    await unfold()
    expect(await screen.findByTestId('entry-issue-reused')).toHaveTextContent(
      'Also the password for GitHub and Netflix.'
    )
    expect(siblings()).toEqual(['GitHub', 'Netflix'])
  })

  it('names three at most, and counts the rest', async () => {
    const group = (size: number, from: number) =>
      Array.from({ length: size }, (_, i) => `${String.fromCharCode(65 + i)}${from}`)
    const four = group(4, 1)
    const five = group(5, 2)
    const entries = [...four, ...five].map(id => loginMeta({ id, title: id }))
    const audit: Audit = Object.fromEntries([
      ...four.map(id => [id, item({ isRepeating: true, reuseGroup: 1 })]),
      ...five.map(id => [id, item({ isRepeating: true, reuseGroup: 2 })])
    ])

    open('A1', audit, entries)
    await unfold()
    expect(await screen.findByTestId('entry-issue-reused')).toHaveTextContent(
      'Also the password for B1, C1, and D1.'
    )
    expect(screen.queryByTestId('entry-issue-more')).not.toBeInTheDocument()

    act(() => setCurrentEntry('A2'))
    await screen.findByRole('heading', { name: 'A2' })
    await unfold()
    expect(siblings()).toEqual(['B2', 'C2'])
    expect(screen.getByTestId('entry-issue-more')).toHaveTextContent('2 more items')
    expect(screen.getByTestId('entry-issue-reused')).toHaveTextContent(
      'Also the password for B2, C2, and 2 more items.'
    )
  })

  it('opens a sibling where it stands when the list shows it', async () => {
    open('mail')
    await unfold()
    await userEvent.click(await screen.findByRole('button', { name: 'GitHub' }))

    expect(useVault.getState().currentId).toBe('github')
    expect(useUi.getState().view).toBe('items')
    expect(await screen.findByRole('heading', { name: 'GitHub' })).toBeInTheDocument()
    await unfold()
    expect(siblings()).toEqual(['Mail', 'Netflix'])
  })

  it('opens a sibling the list does not show in Health, beside the rest of its cluster', async () => {
    withEntries(ENTRIES, AUDIT)
    setView('favorites')
    setCurrentEntry('mail')
    render(<Main />)
    await unfold()
    await userEvent.click(await screen.findByRole('button', { name: 'GitHub' }))

    expect(useUi.getState()).toMatchObject({ view: 'health', healthFilter: 'reused' })
    expect(useVault.getState().currentId).toBe('github')
    const cluster = screen.getAllByTestId('health-cluster')[0]
    expect(
      within(cluster)
        .getAllByTestId('entry-item-title')
        .map(title => title.textContent)
    ).toEqual(['Mail', 'GitHub', 'Netflix'])
    expect(within(cluster).getByRole('option', { selected: true })).toHaveTextContent('GitHub')
  })

  it('does the same for a sibling a search has hidden', async () => {
    open('mail')
    act(() => setFilterQuery('Mail'))
    await unfold()
    await userEvent.click(await screen.findByRole('button', { name: 'Netflix' }))

    expect(useUi.getState()).toMatchObject({ view: 'health', healthFilter: 'reused' })
    expect(useVault.getState().currentId).toBe('netflix')
  })

  it('opens the editor with the generator over the password, and saves through it', async () => {
    open('mail')
    await unfold()
    await userEvent.click(await screen.findByTestId('entry-issue-generate'))

    expect(useVault.getState().editing).toBe(true)
    expect(await screen.findByTestId('generator-dialog')).toBeInTheDocument()
    await screen.findByText('Generated123!')
    await userEvent.click(screen.getByTestId('generator-use-button'))

    await waitFor(() => expect(field('password').value).toBe('Generated123!'))
    await userEvent.click(screen.getByTestId('save-entry-button'))
    // The edit any other edit is: the whole entry goes back with the new
    // password, and the core files the old one in its history.
    expect(calls('save_entry')).toEqual([
      { entry: expect.objectContaining({ id: 'mail', password: 'Generated123!' }) }
    ])
  })

  it('asks for the generator once: a plain edit afterwards opens none', async () => {
    open('mail')
    await unfold()
    await userEvent.click(await screen.findByTestId('entry-issue-generate'))
    expect(await screen.findByTestId('generator-dialog')).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    await userEvent.click(screen.getByTestId('cancel-entry-button'))
    await screen.findByTestId('entry-issues')

    act(() => editEntry())
    expect(await screen.findByTestId('entry-sheet')).toBeInTheDocument()
    expect(screen.queryByTestId('generator-dialog')).not.toBeInTheDocument()
  })

  it('opens the website through the opener the website row uses, when there is one', async () => {
    open('mail')
    await unfold()
    await userEvent.click(await screen.findByTestId('entry-issue-website'))
    expect(openUrl).toHaveBeenCalledWith('https://google.com/')

    act(() => setCurrentEntry('forum'))
    await screen.findByRole('heading', { name: 'Forum' })
    await unfold()
    expect(screen.getByTestId('entry-issue-generate')).toBeInTheDocument()
    expect(screen.queryByTestId('entry-issue-website')).not.toBeInTheDocument()
  })

  // Nothing is wrong with the password itself, so the fix is the editor, not
  // a new password, and there is no site to change one on first.
  it('offers the editor, not a new password, when only the website is unsecured', async () => {
    open('bank', { ...AUDIT, bank: item({ breachCount: 0, unsecured: true }) })

    await unfold()
    const line = await screen.findByTestId('entry-issue-unsecured')
    expect(line).toHaveTextContent('Unsecured')
    expect(line).toHaveTextContent('http://')
    expect(screen.queryByTestId('entry-issue-generate')).not.toBeInTheDocument()
    expect(screen.queryByTestId('entry-issue-hint')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('entry-issue-edit'))
    expect(useVault.getState().editing).toBe(true)
  })

  it('says a password changed here is not changed on the site', async () => {
    open('forum')
    await unfold()
    expect(await screen.findByTestId('entry-issue-hint')).toHaveTextContent(
      'Changing it here doesn’t change it on the website. Update it there too.'
    )
  })

  it('goes quiet when the item is saved, and stays gone once the new audit is clean', async () => {
    const audit = deferred<Audit>()
    mockCommand('get_audit', () => audit.promise)
    mockCommand('save_entry', restamped)
    open('forum')
    await unfold()
    await userEvent.click(await screen.findByTestId('entry-issue-generate'))
    await userEvent.click(await screen.findByTestId('generator-use-button'))
    await userEvent.click(screen.getByTestId('save-entry-button'))

    // Read again, with the answer about the old password not yet replaced.
    expect(await screen.findByRole('heading', { name: 'Forum' })).toBeInTheDocument()
    expect(screen.queryByTestId('entry-sheet')).not.toBeInTheDocument()
    expect(banner()).not.toBeInTheDocument()

    await act(async () => audit.resolve({ ...AUDIT, forum: item({ breachCount: 0 }) }))
    expect(banner()).not.toBeInTheDocument()
  })

  it('comes back after a save the new audit still flags', async () => {
    const audit = deferred<Audit>()
    mockCommand('get_audit', () => audit.promise)
    mockCommand('save_entry', restamped)
    open('forum')
    act(() => editEntry())
    await userEvent.click(await screen.findByTestId('save-entry-button'))
    await waitFor(() => expect(useVault.getState().editing).toBe(false))
    expect(banner()).not.toBeInTheDocument()

    await act(async () => audit.resolve(AUDIT))
    expect(banner()).toBeInTheDocument()
  })

  // The audit after the save never lands: the answer about the old password
  // does not come back in its place.
  it('stays quiet when the audit after a save fails', async () => {
    mockCommand('get_audit', () => Promise.reject({ kind: 'other', message: 'locked' }))
    mockCommand('save_entry', restamped)
    open('forum')
    act(() => editEntry())
    await userEvent.click(await screen.findByTestId('save-entry-button'))

    await waitFor(() =>
      expect(useVault.getState()).toMatchObject({ editing: false, auditing: false })
    )
    expect(await screen.findByRole('heading', { name: 'Forum' })).toBeInTheDocument()
    expect(banner()).not.toBeInTheDocument()
  })

  // A merge from a device whose clock is behind this one's: the row carries a
  // stamp older than the audit on screen, and is a new version all the same.
  it('goes quiet when a merge rewrites the item, whatever the other clock said', async () => {
    const audit = deferred<Audit>()
    open('forum')
    expect(await screen.findByTestId('entry-issues')).toBeInTheDocument()
    mockCommand('get_audit', () => audit.promise)

    act(() => setEntries(rewritten('forum', '2001-01-01T00:00:00.000Z')))
    expect(banner()).not.toBeInTheDocument()

    await act(async () => audit.resolve(AUDIT))
    expect(banner()).toBeInTheDocument()
  })

  // A tag cannot change the password, so the banner stays through the save.
  it('keeps its word across a tag-only save', async () => {
    mockCommand('save_entry', restamped)
    open('forum')
    expect(await screen.findByTestId('entry-issues')).toBeInTheDocument()

    await act(() => saveTags(loginEntry({ id: 'forum', title: 'Forum' }), ['work']))
    expect(banner()).toBeInTheDocument()
  })

  it('keeps its word while another item is written', async () => {
    mockCommand('get_audit', () => deferred<Audit>().promise)
    open('forum')
    expect(await screen.findByTestId('entry-issues')).toBeInTheDocument()

    act(() => setEntries(rewritten('bank')))
    expect(banner()).toBeInTheDocument()
  })

  // The other holders rewritten and not audited again: the line names those
  // still known to share it, and says what reuse means once none is.
  it('names only the holders still known to share the password', async () => {
    mockCommand('get_audit', () => deferred<Audit>().promise)
    open('mail')
    await unfold()
    expect(await screen.findByTestId('entry-issue-reused')).toHaveTextContent(
      'Also the password for GitHub and Netflix.'
    )

    act(() => setEntries(rewritten('github')))
    expect(screen.getByTestId('entry-issue-reused')).toHaveTextContent(
      'Also the password for Netflix.'
    )

    act(() => setEntries(rewritten('netflix', undefined, useVault.getState().items)))
    expect(siblings()).toEqual([])
    expect(screen.getByTestId('entry-issue-reused')).toHaveTextContent(
      'The same password protects more than one account.'
    )
  })

  it('keeps “How we check” to the item it was opened on', async () => {
    open('mail')
    await unfold()
    const explain = await screen.findByTestId('entry-issue-explain')
    expect(explain).toHaveTextContent('How we check')
    expect(explain).toHaveAttribute('aria-expanded', 'false')

    await userEvent.click(explain)
    expect(explain).toHaveAttribute('aria-expanded', 'true')
    expect(explain).toHaveTextContent('Hide details')
    const explainer = screen.getByTestId('entry-issue-explainer')
    expect(explain).toHaveAttribute('aria-controls', explainer.id)
    expect(explainer).toHaveTextContent(/k-anonymity/)

    act(() => setCurrentEntry('chase'))
    await screen.findByRole('heading', { name: 'Chase' })
    await unfold()
    expect(screen.getByTestId('entry-issue-explain')).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByTestId('entry-issue-explainer')).not.toBeInTheDocument()
  })
})
