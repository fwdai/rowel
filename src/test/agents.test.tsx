import { describe, it, expect } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { EVENTS } from '@/api/events'
import type {
  AgentGrant,
  AgentRule,
  BrowserStatus,
  LocalAgent,
  PlaintextServer
} from '@/api/browser'
import Settings from '@/components/Main/Sidebar/Settings'
import { openSettings } from '@/store'
import { subscribeToEvents } from '@/store/events'
import { appStatusDefault, calls, mockCommand } from './ipc'
import { emitEvent } from './events'
import { seedApp } from './utils'

const status = (overrides: Partial<BrowserStatus> = {}): BrowserStatus => ({
  enabled: true,
  keepassxcCompat: true,
  agents: { enabled: false, defaultStandingDays: 7 },
  browsers: [],
  clients: [
    {
      name: 'Work Chrome',
      key: 'AAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjKKK=',
      kind: 'extension',
      createdAtMs: 0
    }
  ],
  ...overrides
})

const agentsOn = () => status({ agents: { enabled: true, defaultStandingDays: 7 } })

const rule = (overrides: Partial<AgentRule> = {}): AgentRule => ({
  id: 'r1',
  clientKey: 'AAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjKKK=',
  clientName: 'Work Chrome',
  itemId: 'gh1',
  itemTitle: 'GitHub',
  origin: 'https://github.com/login',
  target: 'https://github.com/login',
  mode: 'fill',
  expiresAtMs: Date.UTC(2030, 0, 15),
  createdAtMs: Date.UTC(2030, 0, 8),
  ...overrides
})

const grant = (overrides: Partial<AgentGrant> = {}): AgentGrant => ({
  id: 'g1',
  clientKey: 'AAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjKKK=',
  clientName: 'Work Chrome',
  itemId: 'gh1',
  itemTitle: 'GitHub',
  origin: 'https://github.com/login',
  target: 'https://github.com/login',
  mode: 'fill',
  state: 'active',
  expiresAtMs: Date.now() + 12 * 60_000,
  uses: 1,
  ...overrides
})

const openSection = async () => {
  openSettings('browser')
  render(<Settings />)
  return screen.findByTestId('settings-agents-toggle')
}

describe('Settings › Browser & agents › Agents', () => {
  it('is titled for both, and off by default with the lists out of sight', async () => {
    mockCommand('browser_status', () => status())
    const toggle = await openSection()

    expect(screen.getByRole('heading', { name: 'Browser & agents' })).toBeInTheDocument()
    expect(toggle).toHaveAttribute('aria-checked', 'false')
    expect(
      screen.getByText(
        'Let AI agents use logins through the browser extension'
      )
    ).toBeInTheDocument()
    expect(screen.getByTestId('settings-agents-days')).toBeDisabled()
    expect(screen.queryByTestId('settings-agents-rules-empty')).not.toBeInTheDocument()
    expect(screen.queryByTestId('settings-agents-grants-empty')).not.toBeInTheDocument()
  })

  it('turns agents on, and then shows the empty lists', async () => {
    mockCommand('browser_status', () => status())
    mockCommand('browser_set_agents_enabled', ({ enabled }) =>
      status({ agents: { enabled: enabled as boolean, defaultStandingDays: 7 } })
    )
    await openSection()

    await userEvent.click(screen.getByTestId('settings-agents-toggle'))

    expect(calls('browser_set_agents_enabled')).toEqual([{ enabled: true }])
    expect(screen.getByTestId('settings-agents-toggle')).toHaveAttribute('aria-checked', 'true')
    expect(await screen.findByTestId('settings-agents-rules-empty')).toBeInTheDocument()
    expect(await screen.findByTestId('settings-agents-grants-empty')).toBeInTheDocument()
    expect(screen.getByTestId('settings-agents-days')).toBeEnabled()
  })

  it('commits a new default length when the field is left, clamped to 1–90', async () => {
    mockCommand('browser_status', agentsOn)
    mockCommand('browser_set_agents_standing_days', ({ days }) =>
      status({ agents: { enabled: true, defaultStandingDays: days as number } })
    )
    await openSection()
    const days = screen.getByTestId('settings-agents-days')
    expect(days).toHaveValue(7)

    await userEvent.clear(days)
    await userEvent.type(days, '120')
    await userEvent.tab()

    expect(calls('browser_set_agents_standing_days')).toEqual([{ days: 90 }])
    expect(screen.getByTestId('settings-agents-days')).toHaveValue(90)
  })

  it('lists rules and active grants, and removes or ends them', async () => {
    mockCommand('browser_status', agentsOn)
    mockCommand('agent_rules', () => [
      rule(),
      rule({ id: 'r2', expiresAtMs: null, origin: null, target: null })
    ])
    mockCommand('agent_grants', () => [grant(), grant({ id: 'g2', state: 'expired' })])
    await openSection()

    // The two lists load on their own promises: each is waited for.
    const rules = await screen.findAllByTestId('settings-agents-rule')
    expect(rules).toHaveLength(2)
    expect(rules[0]).toHaveTextContent('GitHub')
    expect(rules[0]).toHaveTextContent('https://github.com/login · Work Chrome · until 01/15/2030')
    expect(rules[1]).toHaveTextContent('Work Chrome · until removed')

    const grants = await screen.findAllByTestId('settings-agents-grant')
    expect(grants).toHaveLength(2)
    expect(grants[0]).toHaveTextContent('Work Chrome · https://github.com/login · Expires in 12 minutes')
    expect(within(grants[0]).getByTestId('settings-agents-grant-end')).toBeInTheDocument()
    expect(grants[1]).toHaveTextContent('Ended')
    expect(within(grants[1]).queryByTestId('settings-agents-grant-end')).not.toBeInTheDocument()

    // Removing re-reads the list once Rust has answered; the old rows are
    // still up until then, so the wait is for the list to have changed.
    mockCommand('agent_rules', () => [rule({ id: 'r2', expiresAtMs: null })])
    await userEvent.click(within(rules[0]).getByTestId('settings-agents-rule-remove'))
    expect(calls('agent_revoke_rule')).toEqual([{ id: 'r1' }])
    await waitFor(() => expect(screen.getAllByTestId('settings-agents-rule')).toHaveLength(1))

    mockCommand('agent_grants', () => [grant({ state: 'revoked' })])
    await userEvent.click(within(grants[0]).getByTestId('settings-agents-grant-end'))
    expect(calls('agent_end_grant')).toEqual([{ id: 'g1' }])
    await waitFor(() =>
      expect(screen.getAllByTestId('settings-agents-grant')[0]).toHaveTextContent('Ended')
    )
  })

  // A secret rule or grant names the API pattern or the command line where a
  // fill row names the site, and says in words how the item is used.
  it('shows a header or env row by its target and mode', async () => {
    mockCommand('browser_status', agentsOn)
    mockCommand('agent_rules', () => [
      rule({
        id: 'r-http',
        itemTitle: 'Stripe',
        origin: null,
        target: 'GET, POST api.stripe.com/v1/*',
        mode: 'header'
      })
    ])
    mockCommand('agent_grants', () => [
      grant({
        id: 'g-env',
        clientName: 'rowel run',
        itemTitle: 'CI',
        origin: null,
        target: 'node deploy.js --prod',
        mode: 'env'
      })
    ])
    await openSection()

    expect(await screen.findByTestId('settings-agents-rule')).toHaveTextContent(
      'GET, POST api.stripe.com/v1/* · as a request header · Work Chrome · until 01/15/2030'
    )
    expect(await screen.findByTestId('settings-agents-grant')).toHaveTextContent(
      "rowel run · node deploy.js --prod · in a command's environment · Expires in 12 minutes"
    )
  })

  // A grant for the body says so on its row: the value went as data, not
  // as a credential in a header.
  it('shows a body grant as data in a request body', async () => {
    mockCommand('browser_status', agentsOn)
    mockCommand('agent_grants', () => [
      grant({
        id: 'g-body',
        clientName: 'Claude Code',
        itemTitle: 'Google',
        origin: null,
        target: 'POST oauth2.googleapis.com/token',
        mode: 'body'
      })
    ])
    await openSection()

    expect(await screen.findByTestId('settings-agents-grant')).toHaveTextContent(
      'Claude Code · POST oauth2.googleapis.com/token · as data in a request body'
    )
  })

  it('re-reads both lists when Rust says they changed', async () => {
    mockCommand('browser_status', agentsOn)
    subscribeToEvents()
    await openSection()
    expect(await screen.findByTestId('settings-agents-rules-empty')).toBeInTheDocument()

    mockCommand('agent_rules', () => [rule()])
    mockCommand('agent_grants', () => [grant()])
    act(() => emitEvent(EVENTS.agentsChanged, undefined))

    expect(await screen.findByTestId('settings-agents-rule')).toHaveTextContent('GitHub')
    expect(await screen.findByTestId('settings-agents-grant')).toHaveTextContent('Work Chrome')
  })
})

describe('Settings › Browser & agents › AI agents', () => {
  const none = { plaintext: [], secured: 0 }
  const agents = (connected: boolean): LocalAgent[] => [
    { id: 'claude-code', label: 'Claude Code', detected: true, connected, ...none },
    { id: 'cursor', label: 'Cursor', detected: false, connected: false, ...none }
  ]

  it('is out of sight while agents are off', async () => {
    mockCommand('browser_status', () => status())
    mockCommand('local_agents_status', () => agents(false))
    await openSection()

    expect(screen.queryByTestId('settings-local-agent-claude-code')).not.toBeInTheDocument()
  })

  it('connects an agent found here and disconnects it again, and offers neither for one that is not', async () => {
    mockCommand('browser_status', agentsOn)
    mockCommand('local_agents_status', () => agents(false))
    mockCommand('local_agent_connect', () => agents(true))
    mockCommand('local_agent_disconnect', () => agents(false))
    await openSection()

    const row = await screen.findByTestId('settings-local-agent-claude-code')
    expect(row).toHaveTextContent('Not connected')
    const missing = screen.getByTestId('settings-local-agent-cursor')
    expect(missing).toHaveTextContent('Not found')
    expect(within(missing).queryByRole('button')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('settings-local-agent-claude-code-connect'))
    expect(calls('local_agent_connect')).toEqual([{ id: 'claude-code' }])
    await waitFor(() => expect(row).toHaveTextContent('Connected'))

    await userEvent.click(screen.getByTestId('settings-local-agent-claude-code-disconnect'))
    expect(calls('local_agent_disconnect')).toEqual([{ id: 'claude-code' }])
    await waitFor(() => expect(row).toHaveTextContent('Not connected'))
  })

  it('says why an agent could not be connected', async () => {
    mockCommand('browser_status', agentsOn)
    mockCommand('local_agents_status', () => agents(false))
    mockCommand('local_agent_connect', () =>
      Promise.reject({
        kind: 'other',
        message: 'the command line tool is not bundled with this build'
      })
    )
    await openSection()

    await userEvent.click(await screen.findByTestId('settings-local-agent-claude-code-connect'))

    expect(await screen.findByTestId('settings-local-agents-error')).toHaveTextContent(
      'not bundled with this build'
    )
  })
})

describe('Settings › Browser & agents › AI agents › Secure', () => {
  const TOOL = '/Applications/Rowel.app/Contents/MacOS/rowel-cli run'
  const LINE = 'npx -y @modelcontextprotocol/server-github'
  const flag = (server: string, name: string) =>
    `--env ${name}=rowel://personal/${server}/body.${name}`
  const github: PlaintextServer = {
    name: 'github',
    vars: [
      { name: 'GITHUB_TOKEN', secret: true, flag: flag('github', 'GITHUB_TOKEN') },
      { name: 'LOG_LEVEL', secret: false, flag: flag('github', 'LOG_LEVEL') }
    ],
    launch: TOOL,
    line: LINE,
    securable: true
  }
  const slow: PlaintextServer = {
    name: 'slow',
    vars: [{ name: 'API_KEY', secret: true, flag: flag('slow', 'API_KEY') }],
    launch: TOOL,
    line: 'uvx slow',
    securable: false
  }
  const codex = (plaintext: PlaintextServer[], secured = 0): LocalAgent[] => [
    { id: 'codex', label: 'Codex', detected: true, connected: true, plaintext, secured }
  ]

  // The open lockbox, with its agent access as given, as the app's status
  // reads it.
  const workspaces = (agents: boolean) => ({
    workspaces: [{ id: 'default', name: null, agents }],
    activeWorkspace: 'default'
  })
  const answers = (agents: boolean) =>
    mockCommand('app_status', () => ({ ...appStatusDefault(), ...workspaces(agents) }))
  const lockbox = (agents: boolean) => {
    seedApp(workspaces(agents))
    answers(agents)
  }

  const sidecar = {
    name: 'rowel run',
    key: 'SSSSbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjKKK=',
    kind: 'sidecar' as const,
    createdAtMs: 0
  }

  it('offers to secure an agent’s servers by names and command lines', async () => {
    lockbox(true)
    mockCommand('browser_status', () =>
      status({ agents: { enabled: true, defaultStandingDays: 7 }, clients: [sidecar] })
    )
    mockCommand('local_agents_status', () => codex([github, slow]))
    mockCommand('local_agent_secure', () => codex([slow], 1))
    await openSection()

    expect(await screen.findByTestId('settings-local-agent-codex-plaintext')).toHaveTextContent(
      '2 servers keep keys in plain text'
    )
    await userEvent.click(screen.getByTestId('settings-local-agent-codex-secure'))

    const dialog = await screen.findByTestId('settings-local-agent-secure')
    const server = 'settings-local-agent-secure-server-github'
    const token = within(dialog).getByTestId(`${server}-var-GITHUB_TOKEN`)
    const level = within(dialog).getByTestId(`${server}-var-LOG_LEVEL`)
    expect(token).toHaveAttribute('aria-checked', 'true')
    expect(level).toHaveAttribute('aria-checked', 'false')
    const line = within(dialog).getByTestId(`${server}-line`)
    expect(line).toHaveTextContent(`${TOOL} ${flag('github', 'GITHUB_TOKEN')} -- ${LINE}`)
    expect(within(dialog).getByTestId('settings-local-agent-secure-server-slow')).toHaveTextContent(
      'This one has to be secured by hand.'
    )
    expect(dialog).toHaveTextContent(
      'These servers start only while Rowel is unlocked and this lockbox is open. ' +
        'Each starts without asking for 7 days.'
    )

    // Unticking every box leaves the line as it is, and nothing to secure.
    await userEvent.click(token)
    expect(line.textContent).toBe(LINE)
    expect(screen.getByTestId('settings-local-agent-secure-submit')).toBeDisabled()
    await userEvent.click(level)
    await userEvent.click(token)
    expect(line).toHaveTextContent(
      `${TOOL} ${flag('github', 'GITHUB_TOKEN')} ${flag('github', 'LOG_LEVEL')} -- ${LINE}`
    )
    await userEvent.click(screen.getByTestId('settings-local-agent-secure-submit'))

    expect(calls('local_agent_secure')).toEqual([
      { id: 'codex', server: 'github', vars: ['GITHUB_TOKEN', 'LOG_LEVEL'] }
    ])
    await waitFor(() =>
      expect(screen.queryByTestId('settings-local-agent-secure')).not.toBeInTheDocument()
    )
    expect(screen.getByTestId('settings-local-agent-codex-plaintext')).toHaveTextContent(
      '1 server keeps keys in plain text'
    )
  })

  it('shows an agent whose servers all start through Rowel as done', async () => {
    lockbox(true)
    mockCommand('browser_status', agentsOn)
    mockCommand('local_agents_status', () => codex([], 2))
    await openSection()

    expect(await screen.findByTestId('settings-local-agent-codex-secured')).toHaveTextContent(
      '2 servers start through Rowel'
    )
    expect(screen.queryByTestId('settings-local-agent-codex-secure')).not.toBeInTheDocument()
  })

  // With no command line tool let in, nothing is allowed ahead: the dialog
  // says the first start asks. With the lockbox's agent access off, it says
  // the servers would not start and offers the lockbox's own switch.
  it('says the first start asks, and offers agent access while it is off', async () => {
    lockbox(false)
    mockCommand('browser_status', agentsOn)
    mockCommand('local_agents_status', () => codex([github]))
    await openSection()

    await userEvent.click(await screen.findByTestId('settings-local-agent-codex-secure'))
    const dialog = await screen.findByTestId('settings-local-agent-secure')
    expect(dialog).toHaveTextContent('Rowel asks you to allow each the first time it starts.')
    expect(within(dialog).getByTestId('settings-local-agent-secure-access')).toHaveTextContent(
      'Agents cannot use items in this lockbox yet, so these servers would not start.'
    )
    expect(screen.getByTestId('settings-local-agent-secure-submit')).toBeDisabled()

    answers(true)
    await userEvent.click(screen.getByTestId('settings-local-agent-secure-agents'))

    expect(calls('workspace_set_agents')).toEqual([{ id: 'default', enabled: true }])
    await waitFor(() =>
      expect(screen.queryByTestId('settings-local-agent-secure-access')).not.toBeInTheDocument()
    )
    expect(screen.getByTestId('settings-local-agent-secure-submit')).toBeEnabled()
  })
})

describe('Settings › Lockboxes › edit › agents', () => {
  const edit = async (id: string) => {
    const workspaces = {
      workspaces: [
        { id: 'default', name: null },
        { id: 'w2', name: 'Work', vaultId: 'cafe', synced: true, itemCount: 12 }
      ],
      activeWorkspace: 'default'
    }
    seedApp(workspaces)
    mockCommand('app_status', () => ({ ...appStatusDefault(), ...workspaces }))
    openSettings('workspaces')
    render(<Settings />)
    await userEvent.click(await screen.findByTestId(`workspace-menu-${id}`))
    await userEvent.click(screen.getByTestId(`workspace-edit-${id}`))
    return screen.findByTestId('workspace-edit-agents')
  }

  it('offers the agent-access switch, off, with its note, and saves it', async () => {
    const toggle = await edit('w2')
    expect(toggle).toHaveAttribute('aria-checked', 'false')
    expect(screen.getByText('Agents can use items in this lockbox')).toBeInTheDocument()
    expect(
      screen.getByText(
        'While Rowel is unlocked, an agent with a standing rule uses items here without asking.'
      )
    ).toBeInTheDocument()
    expect(screen.getByTestId('workspace-edit-save')).toBeDisabled()

    await userEvent.click(toggle)
    expect(screen.getByTestId('workspace-edit-save')).toBeEnabled()
    await userEvent.click(screen.getByTestId('workspace-edit-save'))

    expect(calls('workspace_set_agents')).toEqual([{ id: 'w2', enabled: true }])
    expect(calls('workspace_rename')).toEqual([])
    expect(calls('workspace_set_color')).toEqual([])
  })
})
