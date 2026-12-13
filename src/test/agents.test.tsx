import { describe, it, expect } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { EVENTS } from '@/api/events'
import type { AgentGrant, AgentRule, BrowserStatus, LocalAgent } from '@/api/browser'
import Settings from '@/components/Main/Sidebar/Settings'
import { openSettings } from '@/store'
import { subscribeToEvents } from '@/store/events'
import { appStatusDefault, calls, mockCommand } from './ipc'
import { emitEvent } from './events'
import { seedApp } from './utils'

const SOCKET = '/Users/me/Library/Application Support/app.rowel.desktop/ssh-agent.sock'

const status = (overrides: Partial<BrowserStatus> = {}): BrowserStatus => ({
  enabled: true,
  keepassxcCompat: true,
  agents: { enabled: false, defaultStandingDays: 7 },
  sshAgent: { enabled: false, socket: SOCKET },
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
    expect(toggle).toHaveAccessibleName('Allow access for the CLI and AI agents')
    expect(screen.getByText(/The CLI works without browser autofill/)).toBeInTheDocument()
    expect(screen.getByTestId('settings-agents-days')).toBeDisabled()
    expect(screen.queryByTestId('settings-agents-rules-empty')).not.toBeInTheDocument()
    expect(screen.queryByTestId('settings-agents-grants-empty')).not.toBeInTheDocument()
  })

  it('turns agents on without enabling autofill, and shows the empty lists', async () => {
    mockCommand('browser_status', () => status({ enabled: false }))
    mockCommand('browser_set_agents_enabled', ({ enabled }) =>
      status({ enabled: false, agents: { enabled: enabled as boolean, defaultStandingDays: 7 } })
    )
    await openSection()

    await userEvent.click(screen.getByTestId('settings-agents-toggle'))

    expect(calls('browser_set_agents_enabled')).toEqual([{ enabled: true }])
    expect(calls('browser_set_enabled')).toHaveLength(0)
    expect(screen.getByTestId('settings-browser-toggle')).toHaveAttribute('aria-checked', 'false')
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

  // A token rule says on its row that what goes out is a short-lived token,
  // not the key.
  it('shows a token rule as a short-lived token in a request header', async () => {
    mockCommand('browser_status', agentsOn)
    mockCommand('agent_rules', () => [
      rule({
        id: 'r-token',
        itemTitle: 'Microsoft Graph',
        origin: null,
        target: 'graph.microsoft.com/v1.0/*',
        mode: 'token'
      })
    ])
    await openSection()

    expect(await screen.findByTestId('settings-agents-rule')).toHaveTextContent(
      'graph.microsoft.com/v1.0/* · as a short-lived token in a request header · Work Chrome'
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

describe('Settings › Browser & agents › SSH agent', () => {
  // Off by default, with nothing to paste; on, the IdentityAgent line for
  // ~/.ssh/config and the git settings, each with its copy button, and the
  // rules and grants listed though the Agents switch stays off.
  it('turns on by its own switch and then shows what to paste, and the lists', async () => {
    mockCommand('browser_status', () => status())
    mockCommand('browser_set_ssh_agent_enabled', ({ enabled }) =>
      status({ sshAgent: { enabled: enabled as boolean, socket: SOCKET } })
    )
    mockCommand('agent_rules', () => [
      rule({
        id: 'r-ssh',
        clientName: 'SSH on this computer',
        itemTitle: 'Laptop key',
        origin: null,
        target: 'git@github.com',
        mode: 'sign'
      })
    ])
    await openSection()
    const toggle = screen.getByTestId('settings-ssh-agent-toggle')
    expect(toggle).toHaveAttribute('aria-checked', 'false')
    expect(screen.queryByTestId('settings-ssh-agent-config')).not.toBeInTheDocument()
    expect(screen.queryByTestId('settings-agents-rule')).not.toBeInTheDocument()

    await userEvent.click(toggle)

    expect(calls('browser_set_ssh_agent_enabled')).toEqual([{ enabled: true }])
    expect(calls('browser_set_agents_enabled')).toEqual([])
    expect(screen.getByTestId('settings-agents-toggle')).toHaveAttribute('aria-checked', 'false')
    expect(screen.getByTestId('settings-ssh-agent-config')).toHaveTextContent(
      `IdentityAgent "${SOCKET}"`
    )
    expect(screen.getByTestId('settings-ssh-agent-config-copy')).toBeInTheDocument()
    expect(screen.getByTestId('settings-ssh-agent-git').textContent).toBe(
      'git config --global gpg.format ssh\ngit config --global commit.gpgsign true'
    )
    expect(screen.getByText(/finds the agent only through SSH_AUTH_SOCK/)).toBeInTheDocument()
    expect(await screen.findByTestId('settings-agents-rule')).toHaveTextContent(
      'git@github.com · as an SSH signature · SSH on this computer · until 01/15/2030'
    )
  })
})

describe('Settings › Browser & agents › AI agents', () => {
  const agents = (connected: boolean): LocalAgent[] => [
    { id: 'claude-code', label: 'Claude Code', detected: true, connected },
    { id: 'cursor', label: 'Cursor', detected: false, connected: false }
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
