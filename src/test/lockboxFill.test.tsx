import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { Workspace } from '@/api/types'
import Settings from '@/components/Main/Sidebar/Settings'
import { openSettings } from '@/store'
import { appStatusDefault, calls, mockCommand } from './ipc'
import { seedApp } from './utils'

describe('Settings › Lockboxes › edit › fill from this lockbox', () => {
  const edit = async (work: Partial<Workspace>) => {
    const workspaces = {
      workspaces: [{ id: 'default', name: null }, { id: 'w2', name: 'Work', ...work }],
      activeWorkspace: 'default'
    }
    seedApp(workspaces)
    mockCommand('app_status', () => ({ ...appStatusDefault(), ...workspaces }))
    openSettings('workspaces')
    render(<Settings />)
    await userEvent.click(await screen.findByTestId('workspace-menu-w2'))
    await userEvent.click(screen.getByTestId('workspace-edit-w2'))
    await screen.findByTestId('workspace-edit-agents')
  }

  it('offers the switch on, with its note, and saves it off', async () => {
    await edit({ fillWhenNotOpen: true })
    const toggle = screen.getByTestId('workspace-edit-fill')
    expect(toggle).toHaveAttribute('aria-checked', 'true')
    expect(screen.getByText('Fill from this lockbox when another is open')).toBeInTheDocument()
    expect(
      screen.getByText(
        'Your browser and AutoFill offer its logins while you work in another lockbox.'
      )
    ).toBeInTheDocument()
    expect(screen.getByTestId('workspace-edit-save')).toBeDisabled()

    await userEvent.click(toggle)
    await userEvent.click(screen.getByTestId('workspace-edit-save'))

    expect(calls('workspace_set_fill')).toEqual([{ id: 'w2', enabled: false }])
    expect(calls('workspace_set_agents')).toEqual([])
    expect(calls('workspace_rename')).toEqual([])
  })

  it('reads a lockbox from a backend that predates the switch as on', async () => {
    await edit({})
    expect(screen.getByTestId('workspace-edit-fill')).toHaveAttribute('aria-checked', 'true')
  })

  it('turns a switched-off lockbox back on', async () => {
    await edit({ fillWhenNotOpen: false })
    const toggle = screen.getByTestId('workspace-edit-fill')
    expect(toggle).toHaveAttribute('aria-checked', 'false')

    await userEvent.click(toggle)
    await userEvent.click(screen.getByTestId('workspace-edit-save'))

    expect(calls('workspace_set_fill')).toEqual([{ id: 'w2', enabled: true }])
  })

  it('offers no switch for an org lockbox, which never fills beside the open one', async () => {
    await edit({ server: 'https://rowel.example.com' })
    expect(screen.queryByTestId('workspace-edit-fill')).not.toBeInTheDocument()
  })
})
