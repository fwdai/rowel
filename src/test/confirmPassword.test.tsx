import { describe, it, expect } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import ConfirmPassword from '@/components/Main/ConfirmPassword'
import { offerPasswordConfirm, usePrefs, useUi } from '@/store'
import { calls, mockCommandOnce } from './ipc'
import { seedApp } from './utils'

/*
 * The invitation to type the master password once, on a device that has only
 * been unlocked by biometrics: until a typed proof is on record, biometric
 * unlock never gives way to the password.
 */

const card = () => screen.queryByTestId('password-confirm')
const field = () => screen.getByTestId('password-confirm-input')

const offered = () => {
  render(<ConfirmPassword />)
  act(offerPasswordConfirm)
}

const submit = async (password: string) => {
  await userEvent.type(field(), password)
  await userEvent.click(screen.getByTestId('password-confirm-submit'))
}

describe('Confirm your master password', () => {
  it('stays down until an unlock raises it', () => {
    render(<ConfirmPassword />)
    expect(card()).not.toBeInTheDocument()
  })

  it('is not raised where a proof is already on record', () => {
    usePrefs.setState({ passwordProvedMs: Date.now() })
    offered()
    expect(card()).not.toBeInTheDocument()
  })

  it('says how often it will be asked for, by the interval in force', () => {
    usePrefs.setState({ passwordReentryDays: 30 })
    offered()

    expect(card()).toHaveTextContent('Confirm your Master Password')
    expect(card()).toHaveTextContent(
      "Type it once now, and Rowel will ask for it every 30 days so you don't forget it."
    )
    // Unobtrusive: it does not take the caret from whatever has it.
    expect(field()).not.toHaveFocus()
  })

  it('records the password through Rust and goes', async () => {
    offered()

    await submit('correct horse battery')

    expect(calls('confirm_master_password')).toEqual([{ password: 'correct horse battery' }])
    expect(card()).not.toBeInTheDocument()
    expect(useUi.getState().notice).toBe('Master password confirmed')
  })

  // An org lockbox has no password of its own: what is asked for is the
  // master password, which Rust proves against the main lockbox, so the card
  // reads and works the same whichever lockbox is open.
  it('takes the master password with an org lockbox open', async () => {
    seedApp({
      workspaces: [
        { id: 'default', name: null },
        { id: 'org1', name: 'Acme', server: 'https://rowel.acme.test' }
      ],
      activeWorkspace: 'org1'
    })
    offered()

    await submit('correct horse battery')

    expect(calls('confirm_master_password')).toEqual([{ password: 'correct horse battery' }])
    expect(card()).not.toBeInTheDocument()
    expect(useUi.getState().notice).toBe('Master password confirmed')
  })

  it('stays up on a wrong password, with the field emptied', async () => {
    mockCommandOnce('confirm_master_password', () =>
      Promise.reject({ kind: 'invalidPassword', message: 'invalid master password' })
    )
    offered()

    await submit('wrong')

    expect(await screen.findByTestId('password-confirm-error')).toHaveTextContent(
      'Incorrect Master Password'
    )
    expect(field()).toHaveValue('')
    expect(card()).toBeInTheDocument()
  })

  // A wrong password counts against the lock screen's backoff, and while it
  // stands nothing can be sent.
  it('counts down a backoff and takes nothing meanwhile', async () => {
    mockCommandOnce('confirm_master_password', () =>
      Promise.reject({ kind: 'tooManyAttempts', message: 'too many', retryAfterSecs: 8 })
    )
    offered()

    await submit('wrong')

    expect(await screen.findByTestId('password-confirm-error')).toHaveTextContent(
      'Too many failed attempts. Try again in 8s'
    )
    expect(field()).toBeDisabled()
  })

  // "Not now" holds for the session: the flag lives in the session's UI state,
  // which a lock resets.
  it('goes on "Not now" without asking Rust anything', async () => {
    offered()

    await userEvent.click(screen.getByTestId('password-confirm-dismiss'))

    expect(card()).not.toBeInTheDocument()
    expect(useUi.getState().passwordConfirm).toBe(false)
    expect(calls('confirm_master_password')).toEqual([])
  })
})
