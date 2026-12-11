import { describe, it, expect, vi } from 'vitest'
import { openUrl } from '@tauri-apps/plugin-opener'
import type { EntryMeta, EntryType } from '@/api/types'
import { KINDS } from '@/kinds'
import { usePrefs } from '@/store'
import { calls, mockCommand } from '@/test/ipc'
import { loginEntry, loginMeta } from '@/test/utils'
import { actionsFor, primaryAction, runAction } from './actions'

const meta = (type: EntryType, overrides: Partial<EntryMeta> = {}): EntryMeta => ({
  id: 'x',
  type,
  title: 'X',
  tags: [],
  urlHost: '',
  favorite: false,
  ...overrides
})

const ids = (entry: EntryMeta) => actionsFor(entry).map(action => action.id)

describe('the primary action', () => {
  // ⏎ copies what the list's ⌘C copies, named as the detail header names it.
  it.each([
    ['login', 'Copy password'],
    ['card', 'Copy number'],
    ['note', 'Copy note'],
    ['identity', 'Copy number'],
    ['ssh', 'Copy private key'],
    ['apikey', 'Copy key'],
    ['env', 'Copy .env']
  ] as const)('copies a %s’s own secret: %s', (type, label) => {
    expect(primaryAction(meta(type))).toEqual({
      id: 'copy-secret',
      type: 'copy',
      value: 'secret',
      label
    })
  })

  it('leads every kind’s actions', () => {
    for (const kind of KINDS) expect(actionsFor(meta(kind.type))[0].id).toBe('copy-secret')
  })
})

describe('an item’s actions', () => {
  it('offers a login everything it has', () => {
    expect(ids(meta('login', { urlHost: 'github.com' }))).toEqual([
      'copy-secret',
      'copy-username',
      'copy-otp',
      'copy-secretOtp',
      'website',
      'open'
    ])
  })

  it('offers no site to a login that has none', () => {
    expect(ids(meta('login'))).not.toContain('website')
  })

  it('offers a note only its text and the main window', () => {
    expect(ids(meta('note'))).toEqual(['copy-secret', 'open'])
  })

  it('offers an API key its site', () => {
    expect(ids(meta('apikey', { urlHost: 'api.example.com' }))).toEqual([
      'copy-secret',
      'website',
      'open'
    ])
  })
})

describe('runAction', () => {
  it('copies the revealed secret with the auto-clear, and leaves the main window be', async () => {
    usePrefs.setState({ hideOnCopy: true, clipboardTimeoutMs: 45_000 })
    mockCommand('reveal_entry', () => loginEntry({ password: 'hunter2' }))

    const outcome = await runAction(loginMeta(), primaryAction(loginMeta()))

    expect(outcome).toBe('copied')
    expect(calls('copy_to_clipboard')[0]).toMatchObject({
      value: 'hunter2',
      clearAfterMs: 45_000
    })
    expect(calls('hide_window')).toEqual([])
  })

  it('says so when there is nothing to copy', async () => {
    mockCommand('reveal_entry', () => loginEntry({ password: '' }))

    expect(await runAction(loginMeta(), primaryAction(loginMeta()))).toBe('empty')
    expect(calls('copy_to_clipboard')).toEqual([])
  })

  it('opens the site the item keeps, not just its host', async () => {
    mockCommand('reveal_entry', () => loginEntry({ website: 'github.com/login' }))
    const entry = loginMeta({ urlHost: 'github.com' })
    const website = actionsFor(entry).find(action => action.id === 'website')!

    expect(await runAction(entry, website)).toBe('done')
    expect(vi.mocked(openUrl)).toHaveBeenCalledWith('https://github.com/login')
  })

  it('hands "Open in Rowel" to the main window', async () => {
    const entry = loginMeta({ id: 'l7' })
    const open = actionsFor(entry).find(action => action.id === 'open')!

    expect(await runAction(entry, open)).toBe('done')
    expect(calls('quick_open_item')).toEqual([{ id: 'l7' }])
  })
})
