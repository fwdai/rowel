import { describe, it, expect, vi } from 'vitest'
import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { EVENTS } from '@/api/events'
import { ASSOCIATE_TIMEOUT_MS, type BrowserClient, type BrowserStatus } from '@/api/browser'
import Settings from '@/components/Main/Sidebar/Settings'
import BrowserConsent from '@/components/Main/BrowserConsent'
import { openSettings, useUi } from '@/store'
import { subscribeToEvents } from '@/store/events'
import { calls, mockCommand } from './ipc'
import { emitEvent } from './events'

const KEY = 'AAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjKKK='

/** An extension let in, as Rust lists one. */
const ext = (name: string, key: string): BrowserClient => ({
  name,
  key,
  kind: 'extension',
  createdAtMs: 0
})

const status = (overrides: Partial<BrowserStatus> = {}): BrowserStatus => ({
  enabled: false,
  keepassxcCompat: true,
  agents: { enabled: false, defaultStandingDays: 7 },
  sshAgent: { enabled: false, socket: '/tmp/ssh-agent.sock' },
  browsers: [
    { id: 'chrome', label: 'Google Chrome', detected: true, installed: false, conflict: false },
    { id: 'edge', label: 'Microsoft Edge', detected: true, installed: false, conflict: true },
    { id: 'firefox', label: 'Firefox', detected: false, installed: false, conflict: false }
  ],
  clients: [],
  ...overrides
})

const openSection = async () => {
  openSettings('browser')
  render(<Settings />)
  return screen.findByTestId('settings-browser-chrome')
}

describe('Settings › Browser extension', () => {
  it('shows what Rust reports and turns the host on', async () => {
    mockCommand('browser_status', () => status())
    mockCommand('browser_set_enabled', () =>
      status({
        enabled: true,
        browsers: [
          { id: 'chrome', label: 'Google Chrome', detected: true, installed: true, conflict: false },
          { id: 'edge', label: 'Microsoft Edge', detected: true, installed: true, conflict: true }
        ]
      })
    )
    const chrome = await openSection()

    expect(chrome).toHaveTextContent('Detected')
    expect(screen.getByTestId('settings-browser-edge')).toHaveTextContent('Detected')
    expect(screen.getByTestId('settings-browser-firefox')).toHaveTextContent('Not found')
    expect(screen.getByTestId('settings-browser-clients-empty')).toBeInTheDocument()

    await userEvent.click(screen.getByTestId('settings-browser-toggle'))

    expect(calls('browser_set_enabled')).toEqual([{ enabled: true }])
    expect(screen.getByTestId('settings-browser-toggle')).toHaveAttribute('aria-checked', 'true')
    expect(screen.getByTestId('settings-browser-chrome')).toHaveTextContent(/^Google ChromeReady$/)
    // Rowel's own extension works there; only KeePassXC-Browser goes to KeePassXC.
    expect(screen.getByTestId('settings-browser-edge')).toHaveTextContent(
      'Ready — KeePassXC-Browser here connects to KeePassXC'
    )
  })

  it('offers the KeePassXC-Browser toggle only while the host is on', async () => {
    mockCommand('browser_status', () => status())
    await openSection()

    const compat = screen.getByTestId('settings-browser-keepassxc-toggle')
    expect(compat).toHaveAttribute('aria-checked', 'true')
    expect(compat).toBeDisabled()
  })

  it('turns KeePassXC-Browser compatibility off', async () => {
    mockCommand('browser_status', () => status({ enabled: true }))
    mockCommand('browser_set_keepassxc_compat', ({ enabled }) =>
      status({ enabled: true, keepassxcCompat: enabled as boolean })
    )
    await openSection()

    const compat = screen.getByTestId('settings-browser-keepassxc-toggle')
    expect(compat).toBeEnabled()
    await userEvent.click(compat)

    expect(calls('browser_set_keepassxc_compat')).toEqual([{ enabled: false }])
    expect(screen.getByTestId('settings-browser-keepassxc-toggle')).toHaveAttribute(
      'aria-checked',
      'false'
    )
    // The host itself stays on.
    expect(screen.getByTestId('settings-browser-toggle')).toHaveAttribute('aria-checked', 'true')
  })

  it('forgets a connected extension', async () => {
    mockCommand('browser_status', () => status({ clients: [ext('Work Chrome', KEY)] }))
    await openSection()
    const row = screen.getByTestId('settings-browser-client')
    expect(row).toHaveTextContent('Work Chrome')
    expect(row).toHaveTextContent('AAAAbbbb…KKK=')
    expect(within(row).getByTestId('settings-browser-client-kind')).toHaveTextContent(
      /^Browser extension$/
    )

    await userEvent.click(within(row).getByTestId('settings-browser-forget'))

    expect(calls('browser_forget_client')).toEqual([{ key: KEY }])
    expect(screen.queryByTestId('settings-browser-client')).not.toBeInTheDocument()
  })

  // The command line tool the app enrolled is the one client given values.
  // One let in at the dialog by an earlier version is given none, and is
  // listed as what that leaves it.
  it('lists a command line tool as one only when the app enrolled it', async () => {
    const tool = { kind: 'sidecar', platform: 'cli', createdAtMs: 1 } as const
    mockCommand('browser_status', () =>
      status({
        clients: [
          { ...tool, name: 'Rowel CLI', key: 'A', enrolled: true },
          { ...tool, name: 'rowel run', key: 'B' }
        ]
      })
    )
    await openSection()
    const [enrolled, fromTheDialog] = screen.getAllByTestId('settings-browser-client-kind')
    expect(enrolled).toHaveTextContent('Command line tool · Rowel CLI')
    expect(fromTheDialog).toHaveTextContent('Agent · Rowel CLI')
  })

  // Agents are listed with the extensions, each saying what it is and what
  // it runs on, and Forget works the same for either.
  it('lists an agent by its kind and platform, and forgets it the same way', async () => {
    mockCommand('browser_status', () =>
      status({
        clients: [
          ext('Work Chrome', KEY),
          {
            name: 'Claude Code',
            key: 'ZZZZyyyyXXXXwwww0000=',
            kind: 'agent',
            platform: 'claude-code',
            createdAtMs: Date.UTC(2030, 0, 8),
            lastSeenAtMs: Date.UTC(2030, 0, 9)
          },
          { name: 'Helper', key: 'Q', kind: 'agent', platform: 'my-own-tool', createdAtMs: 1 }
        ]
      })
    )
    await openSection()
    expect(screen.getByText('Connected extensions and agents')).toBeInTheDocument()
    const [, agent, other] = screen.getAllByTestId('settings-browser-client')
    expect(agent).toHaveTextContent('Claude Code')
    expect(within(agent).getByTestId('settings-browser-client-kind')).toHaveTextContent(
      'Agent · Claude Code'
    )
    // A platform nobody named is shown as the agent spelled it.
    expect(within(other).getByTestId('settings-browser-client-kind')).toHaveTextContent(
      'Agent · my-own-tool'
    )

    await userEvent.click(within(agent).getByTestId('settings-browser-forget'))
    expect(calls('browser_forget_client')).toEqual([{ key: 'ZZZZyyyyXXXXwwww0000=' }])
  })

  it('marks a connected extension as driven by an agent, and offers no mark for an agent', async () => {
    const agent: BrowserClient = { ...ext('Claude Code', 'agent-key'), kind: 'agent' }
    mockCommand('browser_status', () => status({ clients: [ext('Comet', KEY), agent] }))
    mockCommand('browser_set_driven_by_agent', ({ driven }) =>
      status({
        clients: [{ ...ext('Comet', KEY), drivenByAgent: driven as boolean }, agent]
      })
    )
    await openSection()
    const marks = screen.getAllByTestId('settings-browser-client-driven')
    expect(marks).toHaveLength(1)
    expect(marks[0]).toHaveAttribute('aria-checked', 'false')

    await userEvent.click(marks[0])

    expect(calls('browser_set_driven_by_agent')).toEqual([{ key: KEY, driven: true }])
    expect(screen.getByTestId('settings-browser-client-driven')).toHaveAttribute(
      'aria-checked',
      'true'
    )
  })

  it('takes one change at a time', async () => {
    let settle: (status: BrowserStatus) => void = () => {}
    mockCommand('browser_status', () =>
      status({
        clients: [
          ext('Work Chrome', KEY),
          ext('Home Firefox', 'ZZZZyyyyXXXXwwww0000=')
        ]
      })
    )
    mockCommand('browser_forget_client', () => new Promise(resolve => (settle = resolve)))
    await openSection()
    const [first, second] = screen.getAllByTestId('settings-browser-forget')

    await userEvent.click(first)

    // The first forget is in flight: nothing else can be asked for.
    expect(second).toBeDisabled()
    expect(screen.getByTestId('settings-browser-toggle')).toBeDisabled()
    await userEvent.click(second)
    expect(calls('browser_forget_client')).toEqual([{ key: KEY }])

    await act(async () => settle(status({ clients: [ext('Home Firefox', 'Z')] })))
    expect(screen.getByTestId('settings-browser-forget')).toBeEnabled()
  })

  it('re-reads its list when the consent dialog lets an extension in', async () => {
    mockCommand('browser_status', () => status())
    subscribeToEvents()
    await openSection()
    expect(screen.getByTestId('settings-browser-clients-empty')).toBeInTheDocument()

    mockCommand('browser_status', () => status({ clients: [ext('Work Chrome', KEY)] }))
    act(() => emitEvent(EVENTS.browserClients, undefined))

    expect(await screen.findByTestId('settings-browser-client')).toHaveTextContent('Work Chrome')
  })

  it('holds a refresh until the change in flight has landed', async () => {
    let settle: (status: BrowserStatus) => void = () => {}
    mockCommand('browser_status', () => status({ clients: [ext('Work Chrome', KEY)] }))
    mockCommand('browser_forget_client', () => new Promise(resolve => (settle = resolve)))
    subscribeToEvents()
    await openSection()
    await userEvent.click(screen.getByTestId('settings-browser-forget'))

    // Let in while the forget is out: not read yet, so the forget's own
    // answer is not thrown away as stale.
    mockCommand('browser_status', () => status({ clients: [ext('Home Firefox', 'Z')] }))
    act(() => emitEvent(EVENTS.browserClients, undefined))
    expect(calls('browser_status')).toHaveLength(1)

    await act(async () => settle(status({ clients: [] })))
    expect(calls('browser_status')).toHaveLength(2)
    expect(await screen.findByTestId('settings-browser-client')).toHaveTextContent('Home Firefox')
  })
})

describe('the browser consent dialog', () => {
  const ask = async (key = KEY, id = 'ask-1') => {
    subscribeToEvents()
    render(<BrowserConsent />)
    act(() => emitEvent(EVENTS.browserAssociate, { id, key, kind: 'extension' }))
    return screen.findByTestId('browser-associate-modal')
  }

  it('opens on the ask and sends the name it was given', async () => {
    await ask()
    expect(screen.getByTestId('browser-associate-title')).toHaveTextContent(
      'A browser extension wants to connect to Rowel'
    )
    expect(screen.queryByTestId('browser-associate-agent')).not.toBeInTheDocument()
    expect(screen.getByTestId('browser-associate-fingerprint')).toHaveTextContent('AAAAbbbb…KKK=')
    const name = screen.getByTestId('browser-associate-name')
    expect(name).toHaveValue('Browser')

    await userEvent.clear(name)
    await userEvent.type(name, 'Work laptop')
    await userEvent.click(screen.getByTestId('browser-associate-allow'))

    expect(calls('browser_respond')).toEqual([{ id: 'ask-1', name: 'Work laptop', drivenByAgent: false }])
    expect(screen.queryByTestId('browser-associate-modal')).not.toBeInTheDocument()
    expect(useUi.getState().consentAsk).toBeNull()
  })

  it('marks the browser as driven by an agent when asked to, and never on a refusal', async () => {
    await ask()
    await userEvent.click(screen.getByTestId('browser-associate-driven'))
    await userEvent.click(screen.getByTestId('browser-associate-allow'))
    expect(calls('browser_respond')).toEqual([
      { id: 'ask-1', name: 'Browser', drivenByAgent: true }
    ])

    act(() => emitEvent(EVENTS.browserAssociate, { id: 'ask-2', key: KEY, kind: 'extension' }))
    await userEvent.click(await screen.findByTestId('browser-associate-driven'))
    await userEvent.click(screen.getByTestId('browser-associate-deny'))
    expect(calls('browser_respond').slice(-1)).toEqual([
      { id: 'ask-2', name: null, drivenByAgent: false }
    ])
  })

  it('sends null on Deny', async () => {
    await ask()
    await userEvent.click(screen.getByTestId('browser-associate-deny'))

    expect(calls('browser_respond')).toEqual([{ id: 'ask-1', name: null, drivenByAgent: false }])
    expect(screen.queryByTestId('browser-associate-modal')).not.toBeInTheDocument()
  })

  // An agent is let in to something else than an extension, and the dialog
  // says so: what it is, what it runs on (as its maker spells it), and that
  // it asks to use logins rather than reads them. Its platform is the name
  // it starts with.
  it('names an agent by its platform and says what it will be able to do', async () => {
    subscribeToEvents()
    render(<BrowserConsent />)
    act(() =>
      emitEvent(EVENTS.browserAssociate, {
        id: 'ask-7',
        key: KEY,
        kind: 'agent',
        platform: 'claude-code'
      })
    )
    await screen.findByTestId('browser-associate-modal')

    expect(screen.getByTestId('browser-associate-title')).toHaveTextContent(
      'An agent (Claude Code) wants to connect to Rowel'
    )
    expect(screen.getByTestId('browser-associate-agent')).toHaveTextContent(
      'ask to use your logins'
    )
    expect(screen.getByTestId('browser-associate-agent')).toHaveTextContent('never to read them')
    expect(screen.getByTestId('browser-associate-name')).toHaveValue('Claude Code')
    expect(screen.queryByTestId('browser-associate-driven')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('browser-associate-allow'))
    expect(calls('browser_respond')).toEqual([{ id: 'ask-7', name: 'Claude Code', drivenByAgent: false }])

    // One that said nothing about its platform is an agent all the same.
    act(() => emitEvent(EVENTS.browserAssociate, { id: 'ask-8', key: KEY, kind: 'agent' }))
    expect(screen.getByTestId('browser-associate-title')).toHaveTextContent(
      /^An agent wants to connect to Rowel$/
    )
    expect(screen.getByTestId('browser-associate-name')).toHaveValue('Agent')
  })

  it('replaces an ask still on screen with a newer one, and answers for that one', async () => {
    await ask()
    act(() =>
      emitEvent(EVENTS.browserAssociate, {
        id: 'ask-2',
        key: 'ZZZZyyyyXXXXwwww0000=',
        kind: 'extension'
      })
    )

    expect(screen.getByTestId('browser-associate-fingerprint')).toHaveTextContent('ZZZZyyyy…000=')
    await userEvent.click(screen.getByTestId('browser-associate-allow'))
    expect(calls('browser_respond')).toEqual([{ id: 'ask-2', name: 'Browser', drivenByAgent: false }])

    // The same extension asking again — a retry after a timeout — is a new
    // ask with an id of its own, and the answer names that one.
    act(() =>
      emitEvent(EVENTS.browserAssociate, {
        id: 'ask-3',
        key: 'ZZZZyyyyXXXXwwww0000=',
        kind: 'extension'
      })
    )
    await userEvent.click(screen.getByTestId('browser-associate-allow'))
    expect(calls('browser_respond').slice(-1)).toEqual([{ id: 'ask-3', name: 'Browser', drivenByAgent: false }])
  })

  it('leaves on its own once Rust has given up on the ask', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      await ask()
      act(() => {
        vi.advanceTimersByTime(ASSOCIATE_TIMEOUT_MS)
      })
      expect(screen.queryByTestId('browser-associate-modal')).not.toBeInTheDocument()
      expect(calls('browser_respond')).toEqual([])
    } finally {
      vi.useRealTimers()
    }
  })
})
