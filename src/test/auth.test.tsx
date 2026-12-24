import { describe, it, expect, beforeEach, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Auth from '@/components/Auth'
import { useApp, useUi, flowSetup } from '@/store'
import { subscribeToEvents } from '@/store/events'
import { EVENTS } from '@/api/events'
import type { Workspace } from '@/api/types'
import { emitEvent } from './events'
import { calls, mockCommand, mockCommandOnce } from './ipc'
import { seedApp } from './utils'

const PRIMARY: Workspace = { id: 'default', name: null }
const WORK: Workspace = { id: 'w2', name: 'Work' }

beforeEach(() => vi.clearAllMocks())

describe('Auth', () => {
  it('renders the lock screen', () => {
    render(<Auth biometric={false} />)
    expect(screen.getByPlaceholderText('Master Password')).toBeInTheDocument()
  })

  // The footer is chrome: the bare version, and where the vault lives as a
  // glyph whose sentence is its accessible name (and its tooltip).
  it('footers the version and where the vault lives', async () => {
    render(<Auth biometric={false} />)
    expect(await screen.findByTestId('app-version')).toHaveTextContent('1.0.0')
    expect(screen.queryByText(/Rowel/)).not.toBeInTheDocument()
    expect(screen.getByLabelText('Stored on this device')).toHaveAttribute('data-state', 'off')
  })

  it('shows Drive in the footer once the vault syncs', async () => {
    useApp.setState(state => ({
      sync: { ...state.sync, configured: true, lastSyncedAt: new Date().toISOString() }
    }))
    render(<Auth biometric={false} />)
    const indicator = await screen.findByTestId('sync-indicator')
    expect(indicator).toHaveAttribute('data-state', 'on')
    expect(indicator).toHaveAccessibleName('Synced with Google Drive. Last synced just now')
  })

  it('has no unlock button — Enter is the only way to submit', () => {
    render(<Auth biometric />)
    expect(screen.queryByLabelText('Unseal')).not.toBeInTheDocument()
  })

  it('keeps Touch ID in the field and reveals the eye only once typing starts', async () => {
    render(<Auth biometric />)

    expect(screen.getByLabelText('Touch ID')).toBeInTheDocument()
    expect(screen.queryByLabelText('Reveal passphrase')).not.toBeInTheDocument()

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'a')

    expect(screen.getByLabelText('Reveal passphrase')).toBeInTheDocument()
  })

  it('reveals the passphrase in the input itself, with no copy beside it', async () => {
    render(<Auth biometric={false} />)
    const input = screen.getByPlaceholderText<HTMLInputElement>('Master Password')

    await userEvent.type(input, 'abcd')
    expect(input.type).toBe('password')

    await userEvent.click(screen.getByLabelText('Reveal passphrase'))
    expect(input.type).toBe('text')
    expect(input.value).toBe('abcd')
    // The browser draws the value; nothing else in the document holds it.
    expect(screen.queryByText('abcd')).not.toBeInTheDocument()

    await userEvent.click(screen.getByLabelText('Hide passphrase'))
    expect(input.type).toBe('password')
  })

  it('acknowledges Enter immediately with a verifying state', async () => {
    // Never resolves: we're asserting the in-flight presentation.
    mockCommand('unlock', () => new Promise(() => {}))
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'pw{Enter}')

    expect(screen.getByTestId('unlock-status')).toHaveTextContent('Verifying')
    expect(screen.getByTestId('lock-mascot')).toHaveAttribute('data-state', 'checking')
    expect(screen.getByPlaceholderText('Master Password')).toBeDisabled()
  })

  it('walks the mascot through idle → typing → error → success', async () => {
    mockCommandOnce('unlock', () =>
      Promise.reject({ kind: 'invalidPassword', message: 'invalid master password' })
    )
    mockCommandOnce('unlock', () => ({ entries: [], syncConfigured: false }))
    render(<Auth biometric={false} />)
    const mascot = () => screen.getByTestId('lock-mascot')
    const input = screen.getByPlaceholderText('Master Password')

    expect(mascot()).toHaveAttribute('data-state', 'idle')

    await userEvent.type(input, 'bad')
    expect(mascot()).toHaveAttribute('data-state', 'typing')

    await userEvent.keyboard('{Enter}')
    await waitFor(() => expect(mascot()).toHaveAttribute('data-state', 'error'))

    await userEvent.clear(input)
    await userEvent.type(input, 'right{Enter}')
    await waitFor(() =>
      expect(mascot()).toHaveAttribute('data-state', 'success')
    )
    // The vault entry is held back briefly so the celebration can play.
    expect(useApp.getState().flow).not.toBe('main')
    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
  })

  // The wide and compact lock screens are different components, so a resize
  // across the layout breakpoint during the celebration hold remounts the hook.
  // Rust has already opened the vault by then; the UI must follow it in.
  it('still enters the vault when unmounted during the success hold', async () => {
    mockCommand('unlock', () => ({ entries: [], syncConfigured: false }))
    const { unmount } = render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'right{Enter}')
    await waitFor(() =>
      expect(screen.getByTestId('lock-mascot')).toHaveAttribute('data-state', 'success')
    )
    expect(useApp.getState().flow).not.toBe('main')

    unmount()

    expect(useApp.getState().flow).toBe('main')
  })

  // ...but not when the unmount is because the flow itself moved on: that
  // result describes a session someone else has since replaced.
  it('drops a held unlock if the flow has already left the lock screen', async () => {
    mockCommand('unlock', () => ({ entries: [], syncConfigured: false }))
    const { unmount } = render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'right{Enter}')
    await waitFor(() =>
      expect(screen.getByTestId('lock-mascot')).toHaveAttribute('data-state', 'success')
    )

    flowSetup()
    unmount()

    expect(useApp.getState().flow).toBe('setup')
  })

  it('does not enter a vault that locked during the success hold', async () => {
    subscribeToEvents()
    mockCommand('unlock', () => ({ entries: [], syncConfigured: false, session: 1 }))
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'right{Enter}')
    await waitFor(() =>
      expect(screen.getByTestId('lock-mascot')).toHaveAttribute('data-state', 'success')
    )
    act(() => emitEvent(EVENTS.vaultLocked, { epoch: 2 }))

    await waitFor(
      () => expect(screen.getByTestId('lock-mascot')).not.toHaveAttribute('data-state', 'success'),
      { timeout: 3000 }
    )
    expect(useApp.getState().flow).toBe('auth')
    expect(screen.queryByTestId('unlock-error')).not.toBeInTheDocument()
  })

  it('waits again, with no error, when the vault locked while the key was derived', async () => {
    mockCommand('unlock', () => Promise.reject({ kind: 'locked', message: 'vault is locked' }))
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'right{Enter}')

    await waitFor(() => expect(screen.getByTestId('unlock-status')).not.toHaveTextContent('Verifying'))
    expect(screen.queryByTestId('unlock-error')).not.toBeInTheDocument()
    expect(useApp.getState().flow).toBe('auth')
    expect(screen.getByPlaceholderText('Master Password')).toBeEnabled()
  })

  it('unlocks the vault on Enter', async () => {
    mockCommand('unlock', () => ({ entries: [], syncConfigured: false }))
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'hunter2{Enter}')

    expect(calls('unlock')).toContainEqual({ password: 'hunter2' })
    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
  })

  it('shows an error on a wrong password', async () => {
    mockCommand('unlock', () => Promise.reject({ kind: 'invalidPassword', message: 'invalid master password' }))
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'bad{Enter}')

    expect(await screen.findByText('Incorrect Master Password')).toBeInTheDocument()
  })

  it('names the real problem when the vault schema is newer than the app', async () => {
    mockCommand('unlock', () =>
      Promise.reject({ kind: 'vaultTooNew', message: 'vault requires a newer version of the app' })
    )
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'right{Enter}')

    expect(await screen.findByText('Vault needs a newer version of Rowel')).toBeInTheDocument()
    expect(screen.queryByText('Incorrect Master Password')).not.toBeInTheDocument()
  })

  // The backend keeps I/O and corruption failures out of `invalidPassword` (and
  // out of the lockout count); the screen must not fold them back in.
  it('shows the real cause when the vault fails to open for a non-password reason', async () => {
    mockCommand('unlock', () =>
      Promise.reject({ kind: 'other', message: 'could not open the vault: io: disk I/O error' })
    )
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'right{Enter}')

    expect(await screen.findByTestId('unlock-error')).toHaveTextContent(
      'could not open the vault: io: disk I/O error'
    )
    expect(screen.queryByText('Incorrect Master Password')).not.toBeInTheDocument()
  })

  // A sentence with file names in it, so it is said under the card rather than
  // in the uppercase status line, after a password or a biometric unlock.
  it.each(['unlock', 'unlock_biometric'] as const)(
    'says the key file is missing under the card when %s finds none',
    async command => {
      mockCommand(command, () =>
        Promise.reject({ kind: 'keyFileMissing', message: 'the key file is missing' })
      )
      render(<Auth biometric={command === 'unlock_biometric'} />)

      await userEvent.type(
        screen.getByPlaceholderText('Master Password'),
        command === 'unlock' ? 'right{Enter}' : '{Enter}'
      )

      expect(await screen.findByTestId('form-error')).toHaveTextContent(
        /vault\.kdf\.json, is missing.*from a backup file or your cloud account/
      )
      expect(screen.queryByTestId('unlock-error')).not.toBeInTheDocument()
      expect(screen.queryByText('Incorrect Master Password')).not.toBeInTheDocument()
      expect(screen.getByPlaceholderText('Master Password')).toBeEnabled()
    }
  )

  it('disables the input and shows a countdown on too many attempts', async () => {
    mockCommand('unlock', () =>
      Promise.reject({ kind: 'tooManyAttempts', message: 'too many attempts', retryAfterSecs: 2 })
    )
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'bad{Enter}')

    expect(await screen.findByText(/Try again in 2s/)).toBeInTheDocument()
    expect(screen.getByPlaceholderText('Master Password')).toBeDisabled()
    // The arrow still holds a passphrase, and must not offer to send it.
    expect(screen.getByTestId('masterpass-submit')).toBeDisabled()
  })

  it('unlocks with biometrics', async () => {
    mockCommand('unlock_biometric', () => ({ entries: [], syncConfigured: false }))
    render(<Auth biometric />)

    await userEvent.click(screen.getByLabelText('Touch ID'))

    expect(calls('unlock_biometric')).toHaveLength(1)
    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
  })

  // The browser extension's Unlock button: Rust asks the lock screen to run
  // the same biometric unlock, and is told how it ended so it can bring the
  // window forward for anything but an unlock.
  it('runs the biometric unlock for the browser and says it unlocked', async () => {
    mockCommand('unlock_biometric', () => ({ entries: [], syncConfigured: false }))
    render(<Auth biometric />)

    act(() => emitEvent(EVENTS.browserUnlock, { id: 'ask-1' }))

    await waitFor(() =>
      expect(calls('browser_unlock_finished')).toEqual([{ id: 'ask-1', outcome: 'unlocked' }])
    )
    expect(calls('unlock_biometric')).toHaveLength(1)
    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
  })

  it('tells the browser a dismissed prompt was cancelled and anything else failed', async () => {
    mockCommandOnce('unlock_biometric', () =>
      Promise.reject({ kind: 'cancelled', message: 'cancelled' })
    )
    mockCommandOnce('unlock_biometric', () =>
      Promise.reject({
        kind: 'passwordReentryDue',
        message: 'the master password is asked for every 14 days; enter it to unlock',
        reentryDays: 14
      })
    )
    render(<Auth biometric />)

    act(() => emitEvent(EVENTS.browserUnlock, { id: 'ask-1' }))
    await waitFor(() => expect(calls('browser_unlock_finished')).toHaveLength(1))
    act(() => emitEvent(EVENTS.browserUnlock, { id: 'ask-2' }))
    await waitFor(() => expect(calls('browser_unlock_finished')).toHaveLength(2))

    expect(calls('browser_unlock_finished')).toEqual([
      { id: 'ask-1', outcome: 'cancelled' },
      { id: 'ask-2', outcome: 'failed' }
    ])
    expect(useApp.getState().flow).toBe('auth')
  })

  it('answers the browser at once while an unlock is already under way', async () => {
    let finish: (value: unknown) => void = () => {}
    mockCommand('unlock_biometric', () => new Promise(resolve => (finish = resolve)))
    render(<Auth biometric />)

    await userEvent.click(screen.getByLabelText('Touch ID'))
    act(() => emitEvent(EVENTS.browserUnlock, { id: 'ask-1' }))

    await waitFor(() =>
      expect(calls('browser_unlock_finished')).toEqual([{ id: 'ask-1', outcome: 'failed' }])
    )
    expect(calls('unlock_biometric')).toHaveLength(1)
    act(() => finish({ entries: [], syncConfigured: false }))
    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
  })

  it('asks the biometric gate on Enter with nothing typed', async () => {
    mockCommand('unlock_biometric', () => ({ entries: [], syncConfigured: false }))
    render(<Auth biometric />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), '{Enter}')

    expect(calls('unlock_biometric')).toHaveLength(1)
    expect(calls('unlock')).toHaveLength(0)
    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
  })

  // Every so often Rust refuses biometrics so the master password is not
  // forgotten. The screen says why, calmly, and stops offering the gate it
  // would only refuse again.
  it('asks for the master password when Rust says it is due', async () => {
    mockCommand('unlock_biometric', () =>
      Promise.reject({
        kind: 'passwordReentryDue',
        message: 'the master password is asked for every 14 days; enter it to unlock',
        reentryDays: 14
      })
    )
    render(<Auth biometric />)

    await userEvent.click(screen.getByLabelText('Touch ID'))

    expect(
      await screen.findByText(
        "Enter your master password. Rowel asks for it every 14 days so you don't forget it."
      )
    ).toHaveAttribute('data-testid', 'unlock-status')
    expect(screen.queryByLabelText('Touch ID')).not.toBeInTheDocument()
    expect(screen.getByTestId('lock-mascot')).toHaveAttribute('data-state', 'idle')

    // Nothing typed is no way back to the gate either.
    await userEvent.type(screen.getByPlaceholderText('Master Password'), '{Enter}')
    expect(calls('unlock_biometric')).toHaveLength(1)
  })

  // Until a typed proof is on record biometrics never give way, so Rust has
  // the unlock ask for one, and the card goes up with the session it opened.
  it('invites a typed proof when the biometric unlock says to', async () => {
    mockCommand('unlock_biometric', () => ({
      entries: [],
      syncConfigured: false,
      session: 1,
      confirmPassword: true
    }))
    render(<Auth biometric />)

    await userEvent.click(screen.getByLabelText('Touch ID'))
    expect(useUi.getState().passwordConfirm).toBe(false)

    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
    expect(useUi.getState().passwordConfirm).toBe(true)
  })

  it('invites nothing when the biometric unlock does not say to', async () => {
    mockCommand('unlock_biometric', () => ({ entries: [], syncConfigured: false, session: 1 }))
    render(<Auth biometric />)

    await userEvent.click(screen.getByLabelText('Touch ID'))

    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
    expect(useUi.getState().passwordConfirm).toBe(false)
  })

  // A lock that lands before the unlock is entered refuses it, and the
  // invitation goes with it rather than waiting for the next unlock.
  it('invites nothing for an unlock a lock overtook', async () => {
    useApp.setState({ lockedAt: 5 })
    mockCommand('unlock_biometric', () => ({
      entries: [],
      syncConfigured: false,
      session: 4,
      confirmPassword: true
    }))
    render(<Auth biometric />)

    await userEvent.click(screen.getByLabelText('Touch ID'))

    await waitFor(() => expect(screen.getByTestId('unlock-status')).toHaveTextContent('Vault sealed'))
    expect(useApp.getState().flow).toBe('auth')
    expect(useUi.getState().passwordConfirm).toBe(false)
  })

  // The launch probe already says the password is due: the screen starts on
  // the password with the reason, and does not offer a gate that would refuse.
  it('starts on the password with the reason when the probe says it is due', async () => {
    seedApp({ biometric: { available: true, canEnroll: true, type: 'touch', mode: 'protected', passwordDue: 30 } })
    render(<Auth biometric />)

    expect(screen.getByTestId('unlock-status')).toHaveTextContent(
      "Enter your master password. Rowel asks for it every 30 days so you don't forget it."
    )
    expect(screen.queryByLabelText('Touch ID')).not.toBeInTheDocument()

    await userEvent.type(screen.getByPlaceholderText('Master Password'), '{Enter}')
    expect(calls('unlock_biometric')).toHaveLength(0)
  })

  // An org lockbox's screen cannot take the master password; the reason says
  // where it can be typed.
  it('sends the master password to the main lockbox from an org lockbox', () => {
    seedApp({
      biometric: { available: true, canEnroll: true, type: 'touch', mode: 'protected', passwordDue: 14 },
      workspaces: [PRIMARY, { id: 'org1', name: 'Acme', server: 'https://rowel.acme.test' }],
      activeWorkspace: 'org1'
    })
    render(<Auth biometric />)

    expect(screen.getByTestId('unlock-status')).toHaveTextContent(
      "Switch to your main lockbox and enter your master password there. Rowel asks for it every 14 days so you don't forget it."
    )
  })

  it('submits the passphrase on Enter once something is typed, biometrics or not', async () => {
    mockCommand('unlock', () => ({ entries: [], syncConfigured: false }))
    render(<Auth biometric />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'secret{Enter}')

    expect(calls('unlock')).toHaveLength(1)
    expect(calls('unlock_biometric')).toHaveLength(0)
  })

  it('leaves Enter on an empty field alone without an enrollment', async () => {
    render(<Auth biometric={false} />)

    await userEvent.type(screen.getByPlaceholderText('Master Password'), '{Enter}')

    expect(calls('unlock_biometric')).toHaveLength(0)
    expect(calls('unlock')).toHaveLength(0)
  })

  it('hints ⏎ on the biometric button while the field is empty', async () => {
    render(<Auth biometric />)

    await userEvent.hover(screen.getByLabelText('Touch ID'))
    expect(await screen.findByRole('tooltip', { hidden: true })).toHaveTextContent('Touch ID⏎')

  })

  it('swaps the biometric button for the submit arrow once something is typed', async () => {
    mockCommand('unlock', () => ({ entries: [], syncConfigured: false }))
    render(<Auth biometric />)
    expect(screen.queryByTestId('masterpass-submit')).not.toBeInTheDocument()

    await userEvent.type(screen.getByPlaceholderText('Master Password'), 'secret')
    expect(screen.queryByLabelText('Touch ID')).not.toBeInTheDocument()
    await userEvent.click(screen.getByTestId('masterpass-submit'))

    expect(calls('unlock')).toHaveLength(1)
    expect(calls('unlock_biometric')).toHaveLength(0)
  })

  it('offers the submit arrow from the start without an enrollment, inert while empty', async () => {
    render(<Auth biometric={false} />)

    await userEvent.click(screen.getByTestId('masterpass-submit'))

    expect(calls('unlock')).toHaveLength(0)
    expect(calls('unlock_biometric')).toHaveLength(0)
  })

  it('takes the caret back when the window comes to the front', () => {
    render(<Auth biometric />)
    const input = screen.getByPlaceholderText('Master Password')
    screen.getByLabelText('Touch ID').focus()
    expect(input).not.toHaveFocus()

    fireEvent.focus(window)

    expect(input).toHaveFocus()
  })

  it('leaves the caret in another field when the window comes to the front', () => {
    render(
      <>
        <input aria-label="elsewhere" />
        <Auth biometric />
      </>
    )
    const elsewhere = screen.getByLabelText('elsewhere')
    elsewhere.focus()

    fireEvent.focus(window)

    expect(elsewhere).toHaveFocus()
  })

  it('leaves focus in the open lockbox menu when the window comes to the front', async () => {
    seedApp({ workspaces: [PRIMARY, WORK], activeWorkspace: 'w2' })
    render(<Auth biometric />)
    await userEvent.click(screen.getByTestId('workspace-chip'))
    const row = document.activeElement
    expect(row?.closest('[role="menu"]')).not.toBeNull()

    fireEvent.focus(window)

    expect(row).toHaveFocus()
  })

  // Mid-switch the backend already points at the next vault while the screen
  // still shows the last one, so nothing typed or touched is sent anywhere.
  it('takes no attempt while a workspace switch is in flight', async () => {
    useApp.setState({ switching: true })
    try {
      render(<Auth biometric />)

      await userEvent.click(screen.getByLabelText('Touch ID'))
      await userEvent.type(screen.getByPlaceholderText('Master Password'), 'secret{Enter}')

      expect(calls('unlock_biometric')).toHaveLength(0)
      expect(calls('unlock')).toHaveLength(0)
    } finally {
      useApp.setState({ switching: false })
    }
  })

  // A lockbox that opened with a password of its own stays sealed: the card
  // asks for the vault password next, moves the lockbox onto it, and opens it
  // with it.
  describe('a lockbox on a password of its own', () => {
    const offPassword = () =>
      mockCommandOnce('unlock', () =>
        Promise.reject({
          kind: 'vaultPasswordRequired',
          message: 'this lockbox has a different password; enter the vault password to move it over',
          workspaceId: 'w2'
        })
      )

    it('asks for the vault password, moves the lockbox and opens it', async () => {
      seedApp({ workspaces: [PRIMARY, WORK], activeWorkspace: 'w2' })
      offPassword()
      render(<Auth biometric={false} />)

      await userEvent.type(screen.getByPlaceholderText('Master Password'), 'its-own{Enter}')

      expect(await screen.findByTestId('unlock-status')).toHaveTextContent(
        'Rowel opens every lockbox with your vault password. Enter it to move this lockbox over.'
      )
      const field = screen.getByPlaceholderText('Vault password')
      expect(field).toHaveValue('')

      await userEvent.type(field, 'the-vault{Enter}')

      expect(calls('workspace_adopt_vault_password')).toEqual([
        { workspaceId: 'w2', lockboxPassword: 'its-own', vaultPassword: 'the-vault' }
      ])
      await waitFor(() =>
        expect(calls('unlock')).toEqual([{ password: 'its-own' }, { password: 'the-vault' }])
      )
      await waitFor(() => expect(useApp.getState().flow).toBe('main'))
    })

    it('keeps asking for the vault password after a wrong one', async () => {
      seedApp({ workspaces: [PRIMARY, WORK], activeWorkspace: 'w2' })
      offPassword()
      mockCommandOnce('workspace_adopt_vault_password', () =>
        Promise.reject({ kind: 'invalidPassword', message: 'invalid master password' })
      )
      render(<Auth biometric={false} />)

      await userEvent.type(screen.getByPlaceholderText('Master Password'), 'its-own{Enter}')
      await userEvent.type(await screen.findByPlaceholderText('Vault password'), 'nope{Enter}')

      expect(await screen.findByText('Incorrect Master Password')).toBeInTheDocument()
      expect(screen.getByPlaceholderText('Vault password')).toBeInTheDocument()
      expect(calls('unlock')).toHaveLength(1)
    })

    // The move re-keys the lockbox for good; an unlock that fails after it
    // must not send the spent lockbox password back to the move.
    describe('when the unlock after the move fails', () => {
      const moveThenFailOnce = async () => {
        seedApp({ workspaces: [PRIMARY, WORK], activeWorkspace: 'w2' })
        offPassword()
        mockCommandOnce('unlock', () =>
          Promise.reject({ kind: 'syncBusy', message: 'a sync is already running' })
        )
        render(<Auth biometric={false} />)

        await userEvent.type(screen.getByPlaceholderText('Master Password'), 'its-own{Enter}')
        await userEvent.type(await screen.findByPlaceholderText('Vault password'), 'the-vault{Enter}')

        expect(
          await screen.findByText('Wait for the sync in progress to finish')
        ).toBeInTheDocument()
      }

      it('retries only the unlock, with the vault password it kept', async () => {
        await moveThenFailOnce()

        await userEvent.click(screen.getByTestId('unlock-retry-button'))

        await waitFor(() => expect(useApp.getState().flow).toBe('main'))
        expect(calls('workspace_adopt_vault_password')).toHaveLength(1)
        expect(calls('unlock')).toEqual([
          { password: 'its-own' },
          { password: 'the-vault' },
          { password: 'the-vault' }
        ])
      })

      it('takes the vault password typed again as an unlock, not another move', async () => {
        await moveThenFailOnce()

        const field = screen.getByPlaceholderText('Vault password')
        await userEvent.clear(field)
        await userEvent.type(field, 'the-vault{Enter}')

        await waitFor(() => expect(useApp.getState().flow).toBe('main'))
        expect(calls('workspace_adopt_vault_password')).toHaveLength(1)
        expect(calls('unlock')).toHaveLength(3)
      })
    })
  })

  // A passphrase typed for one vault must not be the one submitted to the next.
  it('starts the next vault on an empty field', async () => {
    seedApp({ workspaces: [PRIMARY, WORK], activeWorkspace: 'default' })
    render(<Auth biometric={false} />)
    const field = screen.getByPlaceholderText('Master Password')
    await userEvent.type(field, 'for-personal')

    act(() => seedApp({ workspaces: [PRIMARY, WORK], activeWorkspace: 'w2' }))

    expect(screen.getByPlaceholderText('Master Password')).toHaveValue('')
  })
})
