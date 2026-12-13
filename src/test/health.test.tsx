import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import Sidebar from '@/components/Main/Sidebar'
import type { Audit, AuditItem } from '@/api/tools'
import type { EntryMeta } from '@/api/types'
import {
  auditDone,
  setCurrentEntry,
  setEntries,
  setPref,
  setView,
  useUi,
  useVault
} from '@/store'
import { deferred, loginEntry, loginMeta, withEntries } from './utils'
import { calls, clearCalls, mockCommand } from './ipc'

const item = (overrides: Partial<AuditItem> = {}): AuditItem => ({
  score: 4,
  isWeak: false,
  isRepeating: false,
  breached: false,
  ...overrides
})

// Six logins: two pairs sharing a password (one pair also breached on one
// side), one weak, one clean. Breach counts are there, as an audit run with
// monitoring on reports them.
const ENTRIES: EntryMeta[] = [
  loginMeta({ id: 'chase', title: 'Chase', username: 'alex@chase.test' }),
  loginMeta({ id: 'github', title: 'GitHub', username: 'alex@gh.test' }),
  loginMeta({ id: 'gitlab', title: 'GitLab' }),
  loginMeta({ id: 'mail', title: 'Mail' }),
  loginMeta({ id: 'shop', title: 'Shop' }),
  loginMeta({ id: 'bank', title: 'Bank' })
]

const AUDIT: Audit = {
  chase: item({ score: 1, isWeak: true, breached: true, breachCount: 40 }),
  github: item({ isRepeating: true, reuseGroup: 1, breachCount: 0 }),
  gitlab: item({ isRepeating: true, reuseGroup: 1, breachCount: 0 }),
  mail: item({ isRepeating: true, reuseGroup: 2, breached: true, breachCount: 2 }),
  shop: item({ score: 1, isWeak: true, isRepeating: true, reuseGroup: 2, breachCount: 0 }),
  bank: item({ breachCount: 0 })
}

const CLEAN: Audit = { bank: item({ breachCount: 0 }), mail: item({ breachCount: 0 }) }

// The same lockbox audited with monitoring off: no breach looked up, either way.
const UNLOOKED: Audit = Object.fromEntries(
  Object.entries(AUDIT).map(([id, found]) => [
    id,
    { ...found, breached: false, breachCount: undefined }
  ])
)

// `null` opens Health before the first audit has landed. The audit the rows
// themselves ask for is setup, not the test's: only later calls are counted.
const open = (audit: Audit | null = AUDIT, monitoring = true) => {
  setPref('breachCheck', monitoring)
  withEntries(ENTRIES, audit ?? undefined)
  setView('health')
  clearCalls('get_audit')
  return render(<Main />)
}

const rows = () => screen.queryAllByTestId('entry-item')
const titles = () => rows().map(row => within(row).getByTestId('entry-item-title').textContent)
const pills = (title: string) => {
  const row = rows().find(r => within(r).getByTestId('entry-item-title').textContent === title)!
  return within(row)
    .getAllByText(/^(breached|reused|weak)$/)
    .map(pill => pill.textContent)
}
const trigger = () => screen.getByTestId('list-title')
// Narrow the list from its title's menu, as All Items is narrowed by kind.
const pick = async (value: string) => {
  await userEvent.click(trigger())
  await userEvent.click(screen.getByTestId(`scope-option-${value}`))
}
// A kind's figure, as its menu item gives it.
const count = (value: string) => {
  fireEvent.click(trigger())
  const figure = screen.getByTestId(`scope-option-${value}-count`).textContent
  fireEvent.click(trigger())
  return figure
}

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('reveal_entry', ({ id }) =>
    loginEntry({ id: id as string, title: ENTRIES.find(entry => entry.id === id)?.title })
  )
})

describe('the Health rail tile', () => {
  it('sits under its own rule after Tags, and is pressed in Health', () => {
    withEntries(ENTRIES, AUDIT)
    render(<Sidebar />)
    const tile = screen.getByTestId('view-health')
    expect(tile).toHaveAttribute('aria-pressed', 'false')

    act(() => setView('health'))
    expect(tile).toHaveAttribute('aria-pressed', 'true')
    // Tags, a rule, then Health.
    const tiles = [...screen.getByRole('navigation').children]
    const tags = tiles.findIndex(child => child.contains(screen.getByTestId('tags-button')))
    expect(tiles[tags + 1].className).toContain('h-px')
    expect(tiles[tags + 2]).toContainElement(tile)
  })

  it('wears a bad dot while anything is breached, and says so in its name', () => {
    withEntries(ENTRIES, AUDIT)
    render(<Sidebar />)
    expect(screen.getByTestId('view-health-dot')).toHaveAttribute('data-tone', 'bad')
    expect(screen.getByTestId('view-health')).toHaveAccessibleName(
      'Lockbox health. 2 breached passwords'
    )
  })

  it('wears a warning dot for the other issues', () => {
    withEntries(ENTRIES, { bank: item(), shop: item({ score: 1, isWeak: true }) })
    render(<Sidebar />)
    expect(screen.getByTestId('view-health-dot')).toHaveAttribute('data-tone', 'warn')
    expect(screen.getByTestId('view-health')).toHaveAccessibleName(
      'Lockbox health. 1 password needs attention'
    )
  })

  it('wears no dot on a clean lockbox, or before the first audit', () => {
    withEntries(ENTRIES, CLEAN)
    const { unmount } = render(<Sidebar />)
    expect(screen.queryByTestId('view-health-dot')).not.toBeInTheDocument()
    expect(screen.getByTestId('view-health')).toHaveAccessibleName('Lockbox health')
    unmount()

    useVault.setState({ audit: null })
    render(<Sidebar />)
    expect(screen.queryByTestId('view-health-dot')).not.toBeInTheDocument()
  })

  it('goes back to the report when pressed over an open item, keeping the filter', async () => {
    open()
    await pick('reused')
    await userEvent.click(screen.getByText('GitHub'))
    expect(useVault.getState().currentId).toBe('github')
    expect(screen.queryByTestId('health-report')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('view-health'))
    expect(useVault.getState().currentId).toBeNull()
    expect(screen.getByTestId('health-report')).toBeInTheDocument()
    expect(trigger()).toHaveTextContent('Reused')
  })

  // The visible way back: the open item itself offers it, in Health only.
  it('offers the way back to the report on an item opened in Health', async () => {
    open()
    await pick('reused')
    await userEvent.click(screen.getByText('GitHub'))

    await userEvent.click(await screen.findByTestId('health-back-to-report'))
    expect(useVault.getState().currentId).toBeNull()
    expect(screen.getByTestId('health-report')).toBeInTheDocument()
    expect(trigger()).toHaveTextContent('Reused')

    await userEvent.click(screen.getByTestId('view-items'))
    await userEvent.click(screen.getByText('GitHub'))
    await screen.findByTestId('entry-pane')
    expect(screen.queryByTestId('health-back-to-report')).not.toBeInTheDocument()
  })

  it('starts the filter over when Health is entered from another view', async () => {
    open()
    await pick('weak')
    await userEvent.click(screen.getByTestId('view-items'))
    await userEvent.click(screen.getByTestId('view-health'))
    expect(useUi.getState().healthFilter).toBe('all')
  })
})

describe('the Health list', () => {
  it('is titled for what it lists, and narrowed from its title as All Items is', async () => {
    open()
    expect(trigger()).toHaveTextContent('All issues')
    expect(trigger()).toHaveAttribute('aria-haspopup', 'menu')
    // The header every list has, less the sort: this one is read most urgent first.
    expect(screen.getByTestId('search-input')).toBeInTheDocument()
    expect(screen.queryByTestId('sort-menu')).not.toBeInTheDocument()

    await userEvent.click(trigger())
    expect(screen.getByTestId('scope-option-all')).toHaveAttribute('aria-checked', 'true')
    expect(screen.getAllByRole('menuitemradio').map(item => item.textContent)).toEqual([
      'All issues5',
      'Breached2',
      'Reused4',
      'Weak2',
      'Unsecured0',
      // The files on this computer, which no check has looked at yet.
      'On this computer—'
    ])
  })

  it('hands the keyboard back to the title once an issue is picked', async () => {
    open()
    trigger().focus()
    await userEvent.keyboard('{Enter}')
    await userEvent.keyboard('{ArrowDown}{Enter}')

    expect(useUi.getState().healthFilter).toBe('breached')
    expect(trigger()).toHaveFocus()
  })

  // A phone on its side: the menu is capped to the room under the title, and
  // its options scroll inside that.
  it('caps the menu to the room under the title', async () => {
    open()
    const height = window.innerHeight
    window.innerHeight = 320
    vi.spyOn(trigger(), 'getBoundingClientRect').mockReturnValue({
      top: 112,
      bottom: 144
    } as DOMRect)

    await userEvent.click(trigger())
    expect(screen.getByRole('menu').lastElementChild).toHaveStyle({ maxHeight: '168px' })
    window.innerHeight = height
  })

  it('counts each filter, an entry once under All', async () => {
    open()
    expect(count('all')).toBe('5')
    expect(count('breached')).toBe('2')
    expect(count('reused')).toBe('4')
    expect(count('weak')).toBe('2')

    await pick('breached')
    expect(trigger()).toHaveTextContent('Breached')
  })

  it('lists every entry once under every filter', async () => {
    open()
    const once = () => expect(new Set(titles()).size).toBe(titles().length)

    expect(titles()).toHaveLength(5)
    once()
    for (const [value, expected] of [
      ['breached', 2],
      ['reused', 4],
      ['weak', 2]
    ] as const) {
      await pick(value)
      expect(titles()).toHaveLength(expected)
      once()
    }
  })

  it('shows every issue a row has, in severity order, whatever the filter', async () => {
    open()
    expect(pills('Chase')).toEqual(['breached', 'weak'])
    expect(pills('Shop')).toEqual(['reused', 'weak'])

    await pick('weak')
    expect(pills('Chase')).toEqual(['breached', 'weak'])

    await pick('breached')
    expect(pills('Mail')).toEqual(['breached', 'reused'])
  })

  it('puts the worst issue first, then the most issues, then the title', () => {
    open()
    expect(titles()).toEqual(['Chase', 'Mail', 'Shop', 'GitHub', 'GitLab'])
  })

  it('wears no stamp and no star on a row', () => {
    setPref('breachCheck', true)
    withEntries([loginMeta({ id: 'chase', title: 'Chase', favorite: true })], AUDIT)
    setView('health')
    render(<Main />)
    expect(screen.queryByTestId('entry-item-star')).not.toBeInTheDocument()
  })

  it('gathers the reused entries by the password they share', async () => {
    open()
    await pick('reused')

    const clusters = screen.getAllByTestId('health-cluster')
    expect(clusters).toHaveLength(2)
    // A tie on size goes to the group with the breach in it.
    const members = clusters.map(cluster =>
      within(cluster)
        .getAllByTestId('entry-item-title')
        .map(title => title.textContent)
    )
    expect(members).toEqual([
      ['Mail', 'Shop'],
      ['GitHub', 'GitLab']
    ])
    expect(clusters[0]).toHaveAccessibleName('2 items · same password')
    expect(within(clusters[0]).getByTestId('health-cluster-caption')).toHaveTextContent(
      '2 items · same password'
    )
  })

  // The rest of its group rewritten and not audited yet: the one left says it
  // shares its password, not that it is a group of one.
  it('captions a reused entry whose fellows have no result yet', async () => {
    open(Object.fromEntries(Object.entries(AUDIT).filter(([id]) => id !== 'gitlab')))
    await pick('reused')

    const [, lone] = screen.getAllByTestId('health-cluster')
    expect(within(lone).getAllByTestId('entry-item-title').map(t => t.textContent)).toEqual([
      'GitHub'
    ])
    expect(lone).toHaveAccessibleName('Same password as other items')
  })

  it('asks to turn monitoring on rather than listing breaches while it is off', async () => {
    mockCommand('get_audit', () => AUDIT)
    open(UNLOOKED, false)
    expect(count('breached')).toBe('—')

    await pick('breached')
    expect(rows()).toHaveLength(0)
    expect(screen.getByTestId('health-list-breach-off')).toHaveTextContent(
      'Breach monitoring is off'
    )

    await userEvent.click(screen.getByTestId('health-list-breach-on'))
    expect(calls('get_audit')).toContainEqual({ checkBreaches: true })
    expect(await screen.findAllByTestId('entry-item')).toHaveLength(2)
  })

  it('says there is nothing to fix on a clean lockbox, without looking broken', () => {
    open(CLEAN)
    expect(rows()).toHaveLength(0)
    expect(screen.getByTestId('health-list-clear')).toHaveTextContent('Nothing to fix here')
    expect(count('all')).toBe('0')
  })

  it('opens the item in place, and keeps it open once it is fixed', async () => {
    open()
    await userEvent.click(screen.getByText('Chase'))
    expect(useVault.getState().currentId).toBe('chase')
    expect(await screen.findByRole('heading', { name: 'Chase' })).toBeInTheDocument()

    // The save re-runs the audit, and the fixed row leaves the list.
    act(() => auditDone({ ...AUDIT, chase: item({ breachCount: 0 }) }))
    expect(titles()).not.toContain('Chase')
    expect(useVault.getState().currentId).toBe('chase')
  })

  it('drops an open item the new filter does not list', async () => {
    open()
    await userEvent.click(screen.getByText('GitHub'))
    await pick('reused')
    expect(useVault.getState().currentId).toBe('github')

    await pick('weak')
    expect(useVault.getState().currentId).toBeNull()
  })

  // As in every list: the arrows walk the rows from the search field, which
  // keeps the caret.
  it('walks the rows with the arrows, across the clusters, from the search field', async () => {
    open()
    await pick('reused')
    const search = screen.getByTestId('search-input')

    await userEvent.click(search)
    await userEvent.keyboard('{ArrowDown}')
    expect(useVault.getState().currentId).toBe('mail')
    expect(search).toHaveFocus()

    await userEvent.keyboard('{ArrowDown}{ArrowDown}')
    expect(useVault.getState().currentId).toBe('github')
    await userEvent.keyboard('{ArrowUp}')
    expect(useVault.getState().currentId).toBe('shop')
  })

  // The search narrows the issues and leaves them in their own order; a
  // cluster keeps whichever of its members match.
  it('is narrowed by the search field, in its own order', async () => {
    open()
    await userEvent.type(screen.getByTestId('search-input'), 'chase')
    expect(titles()).toEqual(['Chase'])
    expect(pills('Chase')).toEqual(['breached', 'weak'])

    await userEvent.clear(screen.getByTestId('search-input'))
    expect(titles()).toHaveLength(5)

    await pick('reused')
    await userEvent.type(screen.getByTestId('search-input'), 'shop')
    expect(titles()).toEqual(['Shop'])
    expect(screen.getAllByTestId('health-cluster')).toHaveLength(1)
  })

  it('says so when the search matches no issue, and offers to clear it', async () => {
    open()
    await userEvent.type(screen.getByTestId('search-input'), 'zzzz')
    expect(screen.getByTestId('empty-search')).toHaveTextContent('No matches for “zzzz”')

    await userEvent.click(screen.getByTestId('empty-search-clear'))
    expect(titles()).toHaveLength(5)
  })

  it('picks no batches', async () => {
    open()
    await userEvent.click(screen.getByText('Chase'))
    await userEvent.keyboard('{Shift>}{ArrowDown}{/Shift}')
    expect(useVault.getState().picked.size).toBe(0)
    expect(screen.getByRole('listbox')).not.toHaveAttribute('aria-multiselectable')
  })
})

describe('the Health report', () => {
  it('stands empty while the audit is out, with no answers in it', () => {
    open(null)
    const report = screen.getByTestId('health-report')
    expect(report).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByTestId('health-verdict')).toHaveTextContent('Checking passwords…')
    expect(screen.getByTestId('health-score')).toHaveTextContent('—')
    expect(screen.getByTestId('health-issue-weak-count')).toHaveTextContent('—')
    expect(screen.queryByTestId('health-review-weak')).not.toBeInTheDocument()
    expect(screen.getByTestId('health-list-loading')).toBeInTheDocument()
  })

  // What an issue is reads true with none found; what to do about it is said
  // only where there is one to do it to.
  it('gives the advice only for an issue that was found', () => {
    open(CLEAN)
    expect(screen.getByTestId('health-issue-weak')).toHaveTextContent(
      'Short or predictable enough for software to guess.'
    )
    expect(screen.getByTestId('health-issue-weak')).not.toHaveTextContent('Replace it')
    expect(screen.getByTestId('health-issue-breached')).not.toHaveTextContent('Change it now.')
  })

  it('says what to do about an issue that was found', () => {
    open()
    expect(screen.getByTestId('health-issue-weak')).toHaveTextContent(
      'Short or predictable enough for software to guess. Replace it with a generated one.'
    )
  })

  it('heads itself and says how fresh it is', () => {
    open()
    expect(screen.getByRole('heading', { name: 'Lockbox health' })).toBeInTheDocument()
    expect(screen.getByTestId('health-checked')).toHaveTextContent('Checked just now')
  })

  it('checks again, saying so while the audit is out', async () => {
    const answer = deferred<Audit>()
    mockCommand('get_audit', () => answer.promise)
    open()

    await userEvent.click(screen.getByTestId('health-check-again'))
    expect(calls('get_audit')).toEqual([{ checkBreaches: true }])
    expect(screen.getByTestId('health-checked')).toHaveTextContent('Checking…')

    // A second press while one is out does not start another.
    await userEvent.click(screen.getByTestId('health-check-again'))
    expect(calls('get_audit')).toHaveLength(1)

    await act(async () => answer.resolve(AUDIT))
    expect(screen.getByTestId('health-checked')).toHaveTextContent('Checked just now')
  })

  it('scores the lockbox and words the score', () => {
    open()
    expect(screen.getByTestId('health-verdict')).toHaveTextContent('At risk')
    expect(screen.getByTestId('health-summary')).toHaveTextContent('1 of 6 passwords are healthy')
  })

  it('splits the passwords by their worst issue, in words as well as the bar', () => {
    open()
    expect(screen.getByTestId('health-distribution-good')).toHaveTextContent('Healthy 1')
    expect(screen.getByTestId('health-distribution-warn')).toHaveTextContent('Needs attention 3')
    expect(screen.getByTestId('health-distribution-bad')).toHaveTextContent('At risk 2')
  })

  // The middle band is every warning-toned issue, so a login whose only issue
  // is its website is not counted as reused or weak.
  it('counts an unsecured-only login under the band for its tone, by the tone’s name', () => {
    open({ chase: item({ breachCount: 0, unsecured: true }), bank: item({ breachCount: 0 }) })
    const band = screen.getByTestId('health-distribution-warn')
    expect(band).toHaveTextContent('Needs attention 1')
    expect(band).not.toHaveTextContent(/reused|weak/i)
    expect(screen.getByTestId('health-issue-unsecured-count')).toHaveTextContent('1')
  })

  it('points at the most urgent issue first, and the link filters to it', async () => {
    open()
    const next = screen.getByTestId('health-next-step')
    expect(next).toHaveTextContent('Start with the 2 breached passwords')

    await userEvent.click(next)
    expect(useUi.getState().healthFilter).toBe('breached')
    expect(titles()).toEqual(['Chase', 'Mail'])
  })

  it('has a row for each issue in severity order, each reviewing its own', async () => {
    open()
    const issues = screen.getByTestId('health-issues')
    expect(within(issues).getAllByRole('heading').map(h => h.textContent)).toEqual([
      'Breached',
      'Reused',
      'Weak',
      'Unsecured'
    ])
    expect(screen.getByTestId('health-issue-reused-count')).toHaveTextContent('4')
    expect(screen.getByTestId('health-issue-reused')).toHaveTextContent(
      'The same password protects more than one account.'
    )

    await userEvent.click(screen.getByTestId('health-review-reused'))
    expect(useUi.getState().healthFilter).toBe('reused')
    expect(screen.getByTestId('health-review-weak')).toHaveAccessibleDescription('Weak')
  })

  it('calls a clean lockbox all clear, every row none found', () => {
    open(CLEAN)
    expect(screen.getByTestId('health-verdict')).toHaveTextContent('All clear')
    expect(screen.getByTestId('health-summary')).toHaveTextContent(
      'Every password is strong, unique and not found in known leaks.'
    )
    expect(screen.getByTestId('health-score')).toHaveTextContent('100')
    for (const kind of ['breached', 'reused', 'weak'])
      expect(screen.getByTestId(`health-issue-${kind}-count`)).toHaveTextContent('None found')
    expect(screen.queryByTestId('health-next-step')).not.toBeInTheDocument()
  })

  it('claims nothing about leaks while monitoring is off', () => {
    open({ bank: item(), mail: item() }, false)
    expect(screen.getByTestId('health-summary')).toHaveTextContent(
      'Every password is strong and unique.'
    )
    expect(screen.getByTestId('health-issue-breached-count')).toHaveTextContent('—')
    expect(screen.getByTestId('health-breach-off')).toHaveTextContent('Breach monitoring is off')
  })

  it('turns monitoring on from the breached row', async () => {
    mockCommand('get_audit', () => CLEAN)
    open({ bank: item(), mail: item() }, false)

    await userEvent.click(screen.getByTestId('health-breach-on'))
    expect(calls('get_audit')).toContainEqual({ checkBreaches: true })
    expect(
      await screen.findByText('Every password is strong, unique and not found in known leaks.')
    ).toBeInTheDocument()
    expect(screen.getByTestId('health-issue-breached-count')).toHaveTextContent('None found')
  })

  it('says how many it could not check rather than calling them clean', async () => {
    mockCommand('get_audit', () => CLEAN)
    open({ bank: item(), mail: item({ breachCount: 0 }) })

    expect(screen.getByTestId('health-issue-breached-count')).toHaveTextContent('—')
    expect(screen.getByTestId('health-breach-unchecked')).toHaveTextContent(
      'Couldn’t check 1 password. You may be offline.'
    )
    expect(screen.getByTestId('health-summary')).toHaveTextContent(
      'Every password is strong and unique.'
    )

    await userEvent.click(screen.getByTestId('health-breach-retry'))
    expect(calls('get_audit')).toHaveLength(1)
    await vi.waitFor(() =>
      expect(screen.getByTestId('health-issue-breached-count')).toHaveTextContent('None found')
    )
  })

  it('says it is still checking while an audit is out', () => {
    open({ bank: item(), mail: item() })
    act(() => useVault.setState({ auditing: true }))
    expect(screen.getByTestId('health-breach-checking')).toHaveTextContent('Checking for leaks…')
    expect(screen.queryByTestId('health-breach-unchecked')).not.toBeInTheDocument()
  })

  it('shows how breaches are checked', async () => {
    open()
    const explain = screen.getByTestId('health-breach-explain')
    expect(explain).toHaveTextContent('How we check')
    await userEvent.click(explain)
    expect(explain).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByTestId('health-breach-explainer')).toHaveTextContent(/k-anonymity/)
  })

  it('gives way to the item when a row is open', async () => {
    open()
    act(() => setCurrentEntry('mail'))
    expect(screen.queryByTestId('health-report')).not.toBeInTheDocument()
  })
})

// Every breach figure on the screen comes from the audit alone (`issueCounts`,
// `distribution`): a dash wherever the lookups gave no answer, a count wherever
// they found something.
describe('breach figures', () => {
  const breachFigures = () => ({
    filter: count('breached'),
    report: screen.getByTestId('health-issue-breached-count').textContent,
    bar: screen.getByTestId('health-distribution-bad').textContent
  })

  // Monitoring on, one password looked up and clean, one whose lookup failed.
  it('shows no clean zero anywhere while a lookup failed', () => {
    open({ bank: item({ breachCount: 0 }), mail: item() })

    expect(breachFigures()).toEqual({ filter: '—', report: '—', bar: 'At risk —' })
    expect(screen.getByTestId('health-verdict')).toHaveTextContent('Strong')
    expect(screen.getByTestId('health-summary')).toHaveTextContent(
      'Every password is strong and unique.'
    )
    expect(screen.queryByTestId('health-next-step')).not.toBeInTheDocument()
    expect(screen.getByTestId('health-breach-unchecked')).toHaveTextContent('Couldn’t check 1')
  })

  it('counts a breach found among passwords that went unchecked, everywhere', () => {
    open({ bank: item(), mail: item({ breached: true, breachCount: 7 }), shop: item() })

    expect(breachFigures()).toEqual({ filter: '1', report: '1', bar: 'At risk 1' })
    expect(screen.getByTestId('health-next-step')).toHaveTextContent(
      'Start with 1 breached password'
    )
    expect(screen.getByTestId('view-health')).toHaveAccessibleName(
      'Lockbox health. 1 breached password'
    )
  })

  it('shows a dash everywhere while monitoring is off', () => {
    open(UNLOOKED, false)
    expect(breachFigures()).toEqual({ filter: '—', report: '—', bar: 'At risk —' })
    expect(screen.getByTestId('health-next-step')).toHaveTextContent(
      'Start with the 4 reused passwords'
    )
  })

  // The switch says why there is no answer; whether there is one is the
  // audit's to say. Switched on with no run out, an audit without lookups is
  // a set of failed lookups, not a clean lockbox.
  it('takes no figure from the switch, only from the audit', () => {
    open(UNLOOKED, true)
    expect(breachFigures()).toEqual({ filter: '—', report: '—', bar: 'At risk —' })
  })
})

describe('an item rewritten under the report', () => {
  // A sync merge restamps a row: what the audit said of its old password is
  // gone at once, and the row is listed again only on what the new audit says.
  it('drops the item until its new audit lands', async () => {
    const answer = deferred<Audit>()
    open()
    mockCommand('get_audit', () => answer.promise)

    act(() =>
      setEntries(
        ENTRIES.map(entry =>
          entry.id === 'chase' ? { ...entry, updatedAt: '2019-06-01T00:00:00.000Z' } : entry
        )
      )
    )
    expect(titles()).not.toContain('Chase')
    expect(screen.getByTestId('health-checked')).toHaveTextContent('Checking…')

    await act(async () => answer.resolve(AUDIT))
    expect(titles()).toContain('Chase')
    expect(screen.getByTestId('health-checked')).toHaveTextContent('Checked just now')
  })

  // Its one password rewritten, the lockbox is being checked, not empty.
  it('says it is checking, never that there is nothing to audit', () => {
    const bank = ENTRIES.find(entry => entry.id === 'bank')!
    setPref('breachCheck', true)
    withEntries([bank], { bank: AUDIT.bank })
    setView('health')
    render(<Main />)
    mockCommand('get_audit', () => deferred<Audit>().promise)

    act(() => setEntries([{ ...bank, updatedAt: '2025-06-01T00:00:00.000Z' }]))

    expect(screen.queryByTestId('empty-health')).not.toBeInTheDocument()
    expect(screen.getByTestId('health-verdict')).toHaveTextContent('Checking passwords…')
    expect(screen.getByTestId('health-issue-breached-count')).toHaveTextContent('—')
  })

  // A clean lockbox and a login just added: until its audit lands the report
  // says nothing of every password, though the score stays up.
  it('holds "All clear" and its line while a new password awaits its audit', async () => {
    const [bank, mail] = ['bank', 'mail'].map(id => ENTRIES.find(entry => entry.id === id)!)
    const chase = ENTRIES.find(entry => entry.id === 'chase')!
    setPref('breachCheck', true)
    withEntries([bank, mail], CLEAN)
    setView('health')
    render(<Main />)
    expect(screen.getByTestId('health-verdict')).toHaveTextContent('All clear')

    const answer = deferred<Audit>()
    mockCommand('get_audit', () => answer.promise)
    act(() => setEntries([bank, mail, chase]))

    expect(screen.getByTestId('health-verdict')).toHaveTextContent('Checking passwords…')
    expect(screen.queryByTestId('health-summary')).not.toBeInTheDocument()
    expect(screen.getByTestId('health-score')).toHaveTextContent('100')

    await act(async () => answer.resolve({ ...CLEAN, chase: AUDIT.chase }))
    expect(screen.getByTestId('health-verdict')).not.toHaveTextContent('Checking')
    expect(screen.getByTestId('health-summary')).toHaveTextContent('2 of 3 passwords are healthy')
  })

  // The first audit failed and nothing is out to answer: say so, with the way
  // to ask again, rather than "checking" for good.
  it('says the audit failed, and offers to try again', async () => {
    mockCommand('get_audit', () => Promise.reject({ kind: 'other', message: 'refused' }))
    await act(async () => withEntries(ENTRIES))
    setView('health')
    render(<Main />)

    expect(screen.getByTestId('health-verdict')).toHaveTextContent('Couldn’t check your passwords')
    expect(screen.getByTestId('health-report')).not.toHaveAttribute('aria-busy')
    mockCommand('get_audit', () => AUDIT)
    await userEvent.click(within(screen.getByTestId('health-list-failed')).getByText('Try again'))

    expect(await screen.findByTestId('health-next-step')).toBeInTheDocument()
  })
})
