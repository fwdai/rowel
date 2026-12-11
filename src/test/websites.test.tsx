import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Show from '@/components/Main/Body/Aside/Show'
import Main from '@/components/Main'
import { setCurrentEntry } from '@/store'
import type { Entry, LoginEntry, Website } from '@/api/types'
import { loginEntry, loginMeta, withEntries } from './utils'
import { calls, mockCommand } from './ipc'
import { toEntryMeta } from './meta'
import { setLayout } from './layout'

const field = (name: string) => document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!
const saved = () => calls('save_entry')[0].entry as LoginEntry

const several: Website[] = [
  { url: 'https://acme.test', match: 'site' },
  { url: 'https://portal.corp.test', match: 'exact' },
  { url: 'https://partner.test', match: 'never' }
]

// The first reveal of a run waits on the pane's modules loading, which a
// busy machine can stretch past the default second.
const LANDED = { timeout: 5000 }

const read = async (overrides: Partial<LoginEntry> = {}) => {
  mockCommand('reveal_entry', () => loginEntry({ website: 'https://acme.test', ...overrides }))
  render(<Show entry={loginMeta()} />)
  await screen.findByTestId('entry-value-website', {}, LANDED)
}

const edit = async (overrides: Partial<LoginEntry> = {}) => {
  mockCommand('reveal_entry', () => loginEntry({ website: 'https://acme.test', ...overrides }))
  withEntries([loginMeta()])
  setCurrentEntry('l1')
  render(<Show entry={loginMeta()} editing />)
  await waitFor(() => expect(field('website')).not.toBeNull(), LANDED)
}

const pickRule = async (index: number, rule: string) => {
  await userEvent.click(screen.getByTestId(`website-rule-${index}`))
  await userEvent.click(await screen.findByTestId(`website-rule-${index}-${rule}`))
}

const save = () => userEvent.click(screen.getByTestId('save-entry-button'))

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('save_entry', ({ entry }) => toEntryMeta(entry as Entry))
})

describe('Reading a login’s websites', () => {
  // One website under the default rule reads as the one row it always was:
  // the address, its open action, and nothing said about how it is matched.
  it('shows one website as the single row it always was', async () => {
    await read()
    expect(screen.getByTestId('entry-value-website')).toHaveTextContent('https://acme.test')
    expect(screen.getAllByText('URL')).toHaveLength(1)
    expect(screen.getByTitle('Open')).toBeInTheDocument()
    expect(screen.queryByTestId('entry-gloss-website')).not.toBeInTheDocument()
    expect(screen.queryByTestId('entry-value-website-1')).not.toBeInTheDocument()
  })

  // Each website its own row, first one first, a quiet note on any not under
  // the default rule, and each copied and opened from its own row.
  it('shows every website on its own row, noting a rule that is not the default', async () => {
    await read({ websites: several })

    expect(screen.getByTestId('entry-value-website')).toHaveTextContent('https://acme.test')
    expect(screen.getByTestId('entry-value-website-1')).toHaveTextContent('https://portal.corp.test')
    expect(screen.getByTestId('entry-value-website-2')).toHaveTextContent('https://partner.test')
    expect(screen.queryByTestId('entry-gloss-website')).not.toBeInTheDocument()
    expect(screen.getByTestId('entry-gloss-website-1')).toHaveTextContent('Exact host only')
    expect(screen.getByTestId('entry-gloss-website-2')).toHaveTextContent('Never filled')
    expect(screen.getAllByTitle('Open')).toHaveLength(3)

    await userEvent.click(screen.getByTestId('entry-value-website-2'))
    expect(calls('copy_to_clipboard')).toContainEqual({
      value: 'https://partner.test',
      clearAfterMs: expect.any(Number)
    })
  })
})

describe('Editing a login’s websites', () => {
  // One website under the default rule edits and saves as it did: no list
  // goes out, only `website`, and there is no second row to remove it for.
  it('saves a login on one website exactly as before', async () => {
    await edit()
    expect(screen.queryByTestId('remove-website-0')).not.toBeInTheDocument()
    expect(screen.getByTestId('website-rule-0')).toHaveAttribute('title', 'Autofill: Whole site')

    await userEvent.clear(field('website'))
    await userEvent.type(field('website'), 'acme.example')
    await save()

    expect(saved().website).toBe('https://acme.example')
    expect(saved()).not.toHaveProperty('websites')
  })

  it('saves a login whose list says no more than its website without one', async () => {
    await edit({ websites: [{ url: 'https://acme.test', match: 'site' }] })
    await save()
    expect(saved().website).toBe('https://acme.test')
    expect(saved()).not.toHaveProperty('websites')
  })

  // A new row takes the caret, gains its scheme when left, and its rule
  // comes from the menu; the list goes out with the first URL as `website`.
  it('adds a website under a rule of its own', async () => {
    await edit()
    await userEvent.click(screen.getByTestId('add-website'))
    expect(field('website-1')).toHaveFocus()
    await userEvent.type(field('website-1'), 'portal.corp.test')
    await userEvent.tab()
    expect(field('website-1')).toHaveValue('https://portal.corp.test')

    await pickRule(1, 'exact')
    expect(screen.getByTestId('website-rule-1')).toHaveAttribute('title', 'Autofill: Exact host')
    await save()

    expect(saved().website).toBe('https://acme.test')
    expect(saved().websites).toEqual([
      { url: 'https://acme.test', match: 'site' },
      { url: 'https://portal.corp.test', match: 'exact' }
    ])
  })

  // The menu names each rule with what it fills, says which is chosen, and
  // is left with Escape without changing anything.
  it('offers the three rules, each with what it fills', async () => {
    await edit({ websites: several })
    await userEvent.click(screen.getByTestId('website-rule-1'))

    const menu = screen.getByRole('menu')
    expect(within(menu).getByText('This site and its subdomains')).toBeInTheDocument()
    expect(within(menu).getByText('Only this exact host')).toBeInTheDocument()
    expect(within(menu).getByText('Never fill here')).toBeInTheDocument()
    expect(screen.getByTestId('website-rule-1-exact')).toHaveAttribute('aria-checked', 'true')
    expect(screen.getByTestId('website-rule-1-exact')).toHaveFocus()

    await userEvent.keyboard('{ArrowDown}{Escape}')
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(screen.getByTestId('website-rule-1')).toHaveFocus()
    await save()
    expect(saved().websites).toEqual(several)
  })

  // Every edit of the first row is written to `website` as well — which the
  // core keeps where the two disagree — so the first row's edit is never lost.
  it('keeps the website the first row’s address on every edit', async () => {
    await edit({ websites: several })
    await userEvent.clear(field('website'))
    await userEvent.type(field('website'), 'https://acme.example')
    await pickRule(0, 'exact')
    await save()

    expect(saved().website).toBe('https://acme.example')
    expect(saved().websites?.[0]).toEqual({ url: 'https://acme.example', match: 'exact' })
    expect(saved().websites?.slice(1)).toEqual(several.slice(1))
  })

  // Removing the first website makes the next one the login's own.
  it('promotes the next website when the first is removed', async () => {
    await edit({ websites: several })
    await userEvent.click(screen.getByTestId('remove-website-0'))
    expect(field('website')).toHaveValue('https://portal.corp.test')
    await save()

    expect(saved().website).toBe('https://portal.corp.test')
    expect(saved().websites).toEqual(several.slice(1))
  })

  // Back to one website under the default rule, the list goes: the login
  // saves as one that never had a list.
  it('drops the list when one plain website is left', async () => {
    await edit()
    await userEvent.click(screen.getByTestId('add-website'))
    await userEvent.type(field('website-1'), 'b.test')
    await userEvent.click(screen.getByTestId('remove-website-1'))
    expect(field('website-1')).toBeNull()
    expect(screen.queryByTestId('remove-website-0')).not.toBeInTheDocument()
    await save()

    expect(saved().website).toBe('https://acme.test')
    expect(saved()).not.toHaveProperty('websites')
  })

  // A row added and left blank is not a website.
  it('saves no blank website', async () => {
    await edit({ websites: several.slice(0, 2) })
    await userEvent.click(screen.getByTestId('add-website'))
    await save()
    expect(saved().websites).toEqual(several.slice(0, 2))
  })
})

describe('A login’s websites on the phone', () => {
  beforeEach(() => setLayout('compact'))

  it('reads, adds and picks a rule on the phone screen', async () => {
    mockCommand('reveal_entry', () =>
      loginEntry({ id: 'l1', title: 'Acme', website: 'https://acme.test', websites: several })
    )
    withEntries([loginMeta({ id: 'l1', title: 'Acme' })])
    render(<Main />)

    await userEvent.click(screen.getByText('Acme'))
    expect(await screen.findByTestId('entry-value-website-1')).toHaveTextContent(
      'https://portal.corp.test'
    )
    expect(screen.getByTestId('entry-gloss-website-2')).toHaveTextContent('Never filled')

    await userEvent.click(screen.getByTestId('more-actions-button'))
    await userEvent.click(screen.getByTestId('edit-entry-button'))
    await userEvent.click(screen.getByTestId('add-website'))
    await userEvent.type(field('website-3'), 'https://sso.acme.test')
    await pickRule(3, 'never')
    await userEvent.click(screen.getByTestId('save-entry-button'))

    expect(saved().website).toBe('https://acme.test')
    expect(saved().websites).toEqual([
      ...several,
      { url: 'https://sso.acme.test', match: 'never' }
    ])
  })
})
