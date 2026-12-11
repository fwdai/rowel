import { describe, it, expect, beforeEach, vi } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Main from '@/components/Main'
import Aside from '@/components/Main/Body/Aside'
import Keyboard from '@/components/Main/Sidebar/Settings/Sections/Keyboard'
import { usePrefs, useUi } from '@/store'
import { withEntries, loginMeta, loginEntry } from './utils'
import { calls, clearCalls, mockCommand } from './ipc'

// Shortcuts moved to other keys in Settings › Keyboard shortcuts: the bindings
// follow, every hint names the new key, and the page records and refuses keys.

const entry = loginEntry({ id: 'l1', username: 'ada@example.com', password: 'hunter2' })
const copied = () => calls('copy_to_clipboard').map(args => args.value)
const remap = (shortcuts: Record<string, string>) => usePrefs.setState({ shortcuts })

beforeEach(() => mockCommand('reveal_entry', () => entry))

describe('a shortcut on another key', () => {
  it('runs from the new key and no longer from the old one', async () => {
    remap({ commands: 'KeyJ' })
    withEntries([loginMeta({ id: 'l1' })])
    render(<Main />)

    await userEvent.keyboard('{Meta>}k{/Meta}')
    expect(useUi.getState().palette).toBe(false)

    await userEvent.keyboard('{Meta>}j{/Meta}')
    expect(useUi.getState().palette).toBe(true)
  })

  it('copies from a row on the new key', async () => {
    remap({ copyUsername: 'KeyJ' })
    withEntries([loginMeta({ id: 'l1' })])
    render(<Main />)
    await userEvent.click(screen.getByTestId('entry-item'))
    clearCalls('copy_to_clipboard')
    const row = screen.getByTestId('entry-item')

    fireEvent.keyDown(row, { key: 'b', code: 'KeyB', metaKey: true })
    fireEvent.keyDown(row, { key: 'j', code: 'KeyJ', metaKey: true })

    await vi.waitFor(() => expect(copied()).toEqual(['ada@example.com']))
  })

  it('is named by its new key in the palette and the cheat sheet', async () => {
    remap({ copyUsername: 'KeyJ', lock: 'KeyO' })
    withEntries([loginMeta({ id: 'l1' })])
    const { unmount } = render(<Aside />)
    const sheet = within(screen.getByTestId('empty-select'))
    expect(sheet.getByText('⌘J')).toBeInTheDocument()
    expect(sheet.getByText('⌘O')).toBeInTheDocument()
    expect(sheet.queryByText('⌘B')).not.toBeInTheDocument()
    unmount()

    render(<Main />)
    await userEvent.keyboard('{Meta>}k{/Meta}')
    await userEvent.keyboard('lock')
    expect(within(screen.getByTestId('command-palette')).getByText('⌘O')).toBeInTheDocument()
  })
})

describe('Settings › Keyboard shortcuts', () => {
  const capture = (id: string) => screen.getByTestId(`settings-shortcut-${id}`)
  const record = async (id: string, key: string) => {
    await userEvent.click(capture(id))
    expect(capture(id)).toHaveTextContent('Press a key…')
    await userEvent.keyboard(key)
  }

  it('records a new key and stores only that change', async () => {
    render(<Keyboard />)
    expect(capture('lock')).toHaveTextContent('⌘L')

    await record('lock', '{Meta>}j{/Meta}')

    expect(capture('lock')).toHaveTextContent('⌘J')
    expect(calls('set_settings')).toContainEqual({ patch: { shortcuts: { lock: 'KeyJ' } } })
  })

  it('refuses a key another action has, a system key and a text-editing key', async () => {
    render(<Keyboard />)

    await record('lock', 'b')
    expect(screen.getByText('⌘B is already used by “Copy username”')).toBeInTheDocument()

    await record('lock', 'q')
    expect(screen.getByText('⌘Q belongs to the system')).toBeInTheDocument()

    await record('lock', 'v')
    expect(screen.getByText('⌘V is kept for editing text')).toBeInTheDocument()

    expect(capture('lock')).toHaveTextContent('⌘L')
    expect(usePrefs.getState().shortcuts).toEqual({})
  })

  it('gives up on Escape', async () => {
    render(<Keyboard />)

    await record('lock', '{Escape}')

    expect(capture('lock')).toHaveTextContent('⌘L')
    expect(calls('set_settings')).toHaveLength(0)
  })

  // WebKit on macOS leaves a clicked button unfocused; a bare click event is
  // the same here, since it moves no focus either.
  it('takes the keyboard when clicked, even where a click moves no focus', async () => {
    render(<Keyboard />)

    fireEvent.click(capture('lock'))
    expect(document.activeElement).toBe(capture('lock'))
    await userEvent.keyboard('j')

    expect(capture('lock')).toHaveTextContent('⌘J')
  })

  it('restores every default at once', async () => {
    remap({ lock: 'KeyJ', copyUrl: 'KeyO' })
    render(<Keyboard />)

    await userEvent.click(screen.getByTestId('settings-shortcuts-reset'))

    expect(usePrefs.getState().shortcuts).toEqual({})
    expect(capture('copyUrl')).toHaveTextContent('⌘U')
    expect(screen.getByTestId('settings-shortcuts-reset')).toBeDisabled()
  })
})

// The global shortcut to the quick window, heard while another app is in front.
describe('Settings › Keyboard shortcuts › Quick search', () => {
  const shortcut = () => screen.getByTestId('settings-quick-access-shortcut')
  const row = () => screen.getByTestId('settings-quick-access-shortcut-row')

  it('records a chord with the modifiers held, and stores it', async () => {
    render(<Keyboard />)
    expect(shortcut()).toHaveTextContent('⇧⌘Space')

    await userEvent.click(shortcut())
    await userEvent.keyboard('{Alt>}{Shift>}k{/Shift}{/Alt}')

    expect(shortcut()).toHaveTextContent('⌥⇧K')
    expect(calls('set_settings')).toContainEqual({
      patch: { quickAccess: { enabled: true, shortcut: 'Alt+Shift+KeyK' } }
    })
  })

  // A bare key would be taken out of every app's typing.
  it('refuses a chord without a modifier', async () => {
    render(<Keyboard />)

    await userEvent.click(shortcut())
    await userEvent.keyboard('{Shift>}k{/Shift}')

    expect(within(row()).getByText('Add a modifier, such as ⌘')).toBeInTheDocument()
    expect(calls('set_settings')).toHaveLength(0)
  })

  it('says so when another app holds the chord', async () => {
    mockCommand('quick_shortcut_status', () => ({ registration: 'refused', wayland: false }))
    render(<Keyboard />)

    expect(
      await within(row()).findByText('Another app is using this shortcut. Choose another.')
    ).toBeInTheDocument()
  })

  it('points a Wayland session at the tray', async () => {
    mockCommand('quick_shortcut_status', () => ({ registration: 'on', wayland: true }))
    render(<Keyboard />)

    expect(await within(row()).findByText(/Quick search is also in the tray menu/)).toBeInTheDocument()
  })

  it('turns off, and asks the OS again once the change is kept', async () => {
    render(<Keyboard />)
    await vi.waitFor(() => expect(calls('quick_shortcut_status')).toHaveLength(1))

    await userEvent.click(screen.getByTestId('settings-quick-access-toggle'))

    expect(usePrefs.getState().quickAccess.enabled).toBe(false)
    expect(screen.queryByTestId('settings-quick-access-shortcut')).not.toBeInTheDocument()
    await vi.waitFor(() => expect(calls('quick_shortcut_status')).toHaveLength(2))
  })
})
