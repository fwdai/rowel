import { describe, it, expect, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import RecoveryKit from '@/components/elements/RecoveryKit'
import RecoveryKitDialog from '@/components/Main/RecoveryKit'
import SecurityRecoveryKit from '@/components/Main/Sidebar/Settings/Sections/Security/RecoveryKit'
import Recovery from '@/components/Auth/Recovery'
import Auth from '@/components/Auth'
import LockScreen from '@/components/Auth/LockScreen'
import Report from '@/components/Main/Health/Report'
import type { KitDraft } from '@/api/recovery'
import { offerRecoveryKit, useApp, useUi } from '@/store'
import { appStatusDefault, calls, mockCommand, mockCommandOnce } from './ipc'
import { seedApp } from './utils'
import { setLayout } from './layout'

const CODE = 'ABCDE-FGHJK-MNPQR-STVWX-YZ012-34567'
const DRAFT: KitDraft = { code: CODE, group: 3, createdAt: Date.UTC(2026, 11, 8, 12) }
const STRONG = 'correct horse battery staple'

const withKit = (createdAt: number | null = DRAFT.createdAt) =>
  seedApp({ recoveryKit: { state: 'kit', createdAt } })

describe('the kit view', () => {
  it('shows the code in six numbered groups, with what it is for', () => {
    render(<RecoveryKit draft={DRAFT} onDone={() => {}} />)

    CODE.split('-').forEach((group, index) => {
      expect(screen.getByTestId(`recovery-kit-group-${index + 1}`)).toHaveTextContent(group)
    })
    expect(screen.getByTestId('recovery-kit-date')).toHaveTextContent('12/08/2026')
    expect(screen.getByText(/anyone with this code and a copy of your vault/i)).toBeInTheDocument()
  })

  it('copies through the clipboard path that clears itself', async () => {
    render(<RecoveryKit draft={DRAFT} onDone={() => {}} />)
    await userEvent.click(screen.getByTestId('recovery-kit-copy'))
    expect(calls('copy_to_clipboard')).toEqual([{ value: CODE, clearAfterMs: 30000 }])
  })

  it('saves the sheet as a text file through the private save dialog', async () => {
    render(<RecoveryKit draft={DRAFT} onDone={() => {}} />)
    await userEvent.click(screen.getByTestId('recovery-kit-save'))
    const [saved] = calls('save_env_file')
    expect(saved.fileNameSuggestion).toBe('Rowel recovery kit.txt')
    expect(saved.body).toContain(CODE)
  })

  it('asks for the group back with the code hidden, and writes nothing on a wrong one', async () => {
    const done = vi.fn()
    render(<RecoveryKit draft={DRAFT} onDone={done} />)
    await userEvent.click(screen.getByTestId('recovery-kit-written'))

    expect(screen.getByText(/type group 3 of your code/i)).toBeInTheDocument()
    expect(screen.queryByText('MNPQR')).not.toBeInTheDocument()
    await userEvent.type(screen.getByTestId('recovery-kit-confirm-input'), 'ABCDE')
    await userEvent.click(screen.getByTestId('recovery-kit-confirm'))

    expect(await screen.findByTestId('recovery-kit-confirm-error')).toHaveTextContent(
      "That doesn't match the group shown"
    )
    expect(done).not.toHaveBeenCalled()
  })

  it('confirms with the group as typed, however it was typed', async () => {
    const done = vi.fn()
    render(<RecoveryKit draft={DRAFT} onDone={done} />)
    await userEvent.click(screen.getByTestId('recovery-kit-written'))
    await userEvent.type(screen.getByTestId('recovery-kit-confirm-input'), 'mnpqr{Enter}')

    await waitFor(() => expect(done).toHaveBeenCalled())
    expect(calls('recovery_kit_confirm')).toEqual([{ group: 'mnpqr' }])
  })

  it('goes back to the code to read it again', async () => {
    render(<RecoveryKit draft={DRAFT} onDone={() => {}} />)
    await userEvent.click(screen.getByTestId('recovery-kit-written'))
    await userEvent.click(screen.getByTestId('recovery-kit-show-again'))
    expect(screen.getByTestId('recovery-kit-group-3')).toHaveTextContent('MNPQR')
  })
})

describe('the kit dialog', () => {
  it('offers a kit after a password change, made without the password', async () => {
    render(<RecoveryKitDialog />)
    act(() => offerRecoveryKit('changed'))

    await userEvent.click(screen.getByTestId('recovery-kit-make'))

    expect(calls('recovery_kit_begin')).toEqual([{ password: null }])
    expect(await screen.findByTestId('recovery-kit-sheet')).toBeInTheDocument()
  })

  it('drops the code Rust holds when it is closed before the group is typed back', async () => {
    render(<RecoveryKitDialog />)
    act(() => offerRecoveryKit('recovered'))
    await userEvent.click(screen.getByTestId('recovery-kit-skip'))

    expect(calls('recovery_kit_cancel')).toHaveLength(1)
    expect(useUi.getState().recoveryKit).toBeNull()
  })
})

describe('Settings › Security › Recovery', () => {
  it('is not offered for a vault whose main lockbox cannot have a kit', () => {
    seedApp({ recoveryKit: { state: 'unsupported', createdAt: null } })
    const { container } = render(<SecurityRecoveryKit />)
    expect(container).toBeEmptyDOMElement()
  })

  it('makes one behind the master password and shows it', async () => {
    render(
      <>
        <SecurityRecoveryKit />
        <RecoveryKitDialog />
      </>
    )
    await userEvent.click(screen.getByTestId('settings-recovery-kit-create-toggle'))
    await userEvent.type(screen.getByTestId('settings-recovery-kit-create-password'), 'pw')
    await userEvent.click(screen.getByTestId('settings-recovery-kit-create-submit'))

    expect(calls('recovery_kit_begin')).toEqual([{ password: 'pw' }])
    expect(await screen.findByTestId('recovery-kit-modal')).toBeInTheDocument()
  })

  it('says when the kit was made, and what replacing or removing it costs', async () => {
    withKit()
    render(<SecurityRecoveryKit />)
    expect(screen.getByTestId('settings-recovery-kit')).toHaveTextContent('Created 12/08/2026')

    await userEvent.click(screen.getByTestId('settings-recovery-kit-remove-toggle'))
    expect(screen.getByTestId('settings-recovery-kit-remove-consequence')).toHaveTextContent(
      'The old code stops working. Your other devices will ask for your master password once.'
    )
    await userEvent.type(screen.getByTestId('settings-recovery-kit-remove-password'), 'pw')
    await userEvent.click(screen.getByTestId('settings-recovery-kit-remove-submit'))

    expect(calls('recovery_kit_remove')).toEqual([{ password: 'pw' }])
    await waitFor(() => expect(calls('app_status').length).toBeGreaterThan(0))
  })

  // A lockbox the remove could not re-key still answers to the old code. The
  // row that asked gives way to the one that makes a kit, and the warning
  // stays.
  it('keeps saying some lockboxes were left as they were once the kit is gone', async () => {
    withKit()
    mockCommandOnce('recovery_kit_remove', () => ({ unchanged: ['b1'], kit: null }))
    mockCommand('app_status', () => ({
      ...appStatusDefault(),
      recoveryKit: { state: 'none', createdAt: null }
    }))
    render(<SecurityRecoveryKit />)
    await userEvent.click(screen.getByTestId('settings-recovery-kit-remove-toggle'))
    await userEvent.type(screen.getByTestId('settings-recovery-kit-remove-password'), 'pw')
    await userEvent.click(screen.getByTestId('settings-recovery-kit-remove-submit'))

    expect(await screen.findByTestId('settings-recovery-kit-create')).toBeInTheDocument()
    expect(screen.getByTestId('settings-recovery-kit-unchanged')).toBeInTheDocument()
  })

  it('shows the new code a replace begins', async () => {
    withKit()
    render(
      <>
        <SecurityRecoveryKit />
        <RecoveryKitDialog />
      </>
    )
    await userEvent.click(screen.getByTestId('settings-recovery-kit-replace-toggle'))
    await userEvent.type(screen.getByTestId('settings-recovery-kit-replace-password'), 'pw')
    await userEvent.click(screen.getByTestId('settings-recovery-kit-replace-submit'))

    expect(calls('recovery_kit_replace')).toEqual([{ password: 'pw' }])
    expect(await screen.findByTestId('recovery-kit-sheet')).toBeInTheDocument()
  })
})

describe('recovering on the lock screen', () => {
  it('is reached from a quiet link under the card', async () => {
    withKit(null)
    render(<Auth biometric={false} />)
    await userEvent.click(screen.getByTestId('forgot-password-link'))
    expect(screen.getByTestId('recovery-form')).toBeInTheDocument()
    await userEvent.click(screen.getByTestId('recovery-back'))
    expect(screen.getByTestId('unlock-password-input')).toBeInTheDocument()
  })

  it('is reached on the phone too, under the passphrase card', async () => {
    setLayout('compact')
    withKit(null)
    render(<LockScreen biometric={false} />)
    await userEvent.click(screen.getByTestId('forgot-password-link'))
    expect(screen.getByTestId('recovery-form')).toBeInTheDocument()
  })

  it('says plainly when this device holds no kit', () => {
    render(<Recovery onBack={() => {}} />)
    expect(screen.queryByTestId('recovery-form')).not.toBeInTheDocument()
    expect(screen.getByText('No recovery kit here')).toBeInTheDocument()
  })

  it('points out a typo before anything is tried', async () => {
    withKit(null)
    mockCommand('recovery_code_check', () =>
      Promise.reject({ kind: 'recoveryCodeTypo', message: 'typo' })
    )
    render(<Recovery onBack={() => {}} />)
    await userEvent.type(screen.getByTestId('recovery-form-code'), 'abcde fghjk')
    await userEvent.tab()

    expect(await screen.findByText(/This code has a typo in it/)).toBeInTheDocument()
    expect(calls('recover_with_code')).toHaveLength(0)
  })

  it('takes a pasted code as it is, sets the new password and offers a new kit', async () => {
    withKit(null)
    render(<Recovery onBack={() => {}} />)
    await userEvent.click(screen.getByTestId('recovery-form-code'))
    await userEvent.paste(' abcde fghjk-mnpqr stvwx yz012 34567 ')
    await userEvent.type(screen.getByTestId('recovery-form-password'), STRONG)
    await userEvent.type(screen.getByTestId('recovery-form-confirm'), STRONG)
    await userEvent.click(screen.getByTestId('recovery-form-submit'))

    await waitFor(() =>
      expect(calls('recover_with_code')).toEqual([
        { code: ' abcde fghjk-mnpqr stvwx yz012 34567 ', newPassword: STRONG }
      ])
    )
    await waitFor(() => expect(useApp.getState().flow).toBe('main'))
    expect(useUi.getState().recoveryKit).toEqual({
      step: 'offer',
      reason: 'recovered',
      unchanged: []
    })
  })

  it('refuses a short or mismatched password without asking Rust', async () => {
    withKit(null)
    render(<Recovery onBack={() => {}} />)
    await userEvent.type(screen.getByTestId('recovery-form-code'), CODE)
    await userEvent.type(screen.getByTestId('recovery-form-password'), STRONG)
    await userEvent.type(screen.getByTestId('recovery-form-confirm'), `${STRONG}!`)
    await userEvent.click(screen.getByTestId('recovery-form-submit'))

    expect(await screen.findByText('Passwords do not match')).toBeInTheDocument()
    expect(calls('recover_with_code')).toHaveLength(0)
  })

  it('shows a code that does not open the vault under the code', async () => {
    withKit(null)
    mockCommandOnce('recover_with_code', () =>
      Promise.reject({ kind: 'recoveryCodeWrong', message: 'wrong' })
    )
    render(<Recovery onBack={() => {}} />)
    await userEvent.type(screen.getByTestId('recovery-form-code'), CODE)
    await userEvent.type(screen.getByTestId('recovery-form-password'), STRONG)
    await userEvent.type(screen.getByTestId('recovery-form-confirm'), STRONG)
    await userEvent.click(screen.getByTestId('recovery-form-submit'))

    expect(await screen.findByText('This recovery code does not open this vault')).toBeInTheDocument()
    expect(useApp.getState().flow).not.toBe('main')
  })
})

describe('the Health nudge', () => {
  it('stands between the score and the issues while the vault has no kit', () => {
    render(<Report />)
    expect(screen.getByTestId('health-recovery-kit')).toBeInTheDocument()
  })

  it('is gone once there is a kit', () => {
    withKit()
    render(<Report />)
    expect(screen.queryByTestId('health-recovery-kit')).not.toBeInTheDocument()
  })
})
