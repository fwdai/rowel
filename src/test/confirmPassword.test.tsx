import { describe, it, expect } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import ConfirmPassword from '@/components/Main/ConfirmPassword'
import { clearSession, enterMain, usePrefs, useUi } from '@/store'
import { calls, mockCommandOnce } from './ipc'
import { seedApp } from './utils'

/*
 * The invitation to type the master password once, on a device that has only
 * been unlocked by biometrics: until a typed proof is on record, biometric
 * unlock never gives way to the password. Rust says when to ask, on the
 * biometric unlock's answer (`confirmPassword`); the card goes up once that
 * unlock is entered, and at most once per launch.
 */

const card = () => screen.queryByTestId('password-confirm')
const field = () => screen.getByTestId('password-confirm-input')

// An unlock entered, as the lock screen enters it, with or without Rust
// asking for the confirmation; and the lock that ends it.
const unlocked = (confirmPassword?: boolean) =>
  act(async () => {
    await enterMain({ entries: [], syncConfigured: false, session: 1, confirmPassword })
  })
const locked = () => act(clearSession)

const offered = async () => {
  render(<ConfirmPassword />)
  await unlocked(true)
}

const submit = async (password: string) => {
  await userEvent.type(field(), password)
  await userEvent.click(screen.getByTestId('password-confirm-submit'))
}

describe('Confirm your master password', () => {
  it('stays down until an unlock asks for it', async () => {
    render(<ConfirmPassword />)
    await unlocked()
    expect(card()).not.toBeInTheDocument()
  })

  it('says how often it will be asked for, by the interval in force', async () => {
    usePrefs.setState({ passwordReentryDays: 30 })
    await offered()

    expect(screen.getByRole('region', { name: 'Confirm your Master Password' })).toBe(card())
    expect(card()).toHaveTextContent(
      "Type it once now, and Rowel will ask for it every 30 days so you don't forget it."
    )
    // Unobtrusive: it does not take the caret from whatever has it.
    expect(field()).not.toHaveFocus()
  })

  it('records the password through Rust and goes', async () => {
    await offered()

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
    await offered()

    await submit('correct horse battery')

    expect(calls('confirm_master_password')).toEqual([{ password: 'correct horse battery' }])
    expect(card()).not.toBeInTheDocument()
    expect(useUi.getState().notice).toBe('Master password confirmed')
  })

  it('stays up on a wrong password, with the field emptied', async () => {
    mockCommandOnce('confirm_master_password', () =>
      Promise.reject({ kind: 'invalidPassword', message: 'invalid master password' })
    )
    await offered()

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
    await offered()

    await submit('wrong')

    expect(await screen.findByTestId('password-confirm-error')).toHaveTextContent(
      'Too many failed attempts. Try again in 8s'
    )
    expect(field()).toBeDisabled()
  })

  it('goes on "Not now" without asking Rust anything', async () => {
    await offered()

    await userEvent.click(screen.getByTestId('password-confirm-dismiss'))

    expect(card()).not.toBeInTheDocument()
    expect(calls('confirm_master_password')).toEqual([])
  })

  // Escape with focus inside is "Not now"; outside it, it is not the card's.
  it('goes on Escape from inside it', async () => {
    await offered()

    await userEvent.click(field())
    await userEvent.keyboard('{Escape}')

    expect(card()).not.toBeInTheDocument()
    expect(calls('confirm_master_password')).toEqual([])
  })

  // With the default one-minute auto-lock, a biometric-only user unlocks all
  // day: once a launch is all the card gets, dismissed or merely seen.
  it('comes up once per launch, whatever became of it', async () => {
    await offered()
    await userEvent.click(screen.getByTestId('password-confirm-dismiss'))

    locked()
    await unlocked(true)
    expect(card()).not.toBeInTheDocument()

    locked()
    await unlocked(true)
    expect(card()).not.toBeInTheDocument()
  })

  it('does not come back after a lock took it down unanswered', async () => {
    await offered()
    expect(card()).toBeInTheDocument()

    locked()
    expect(card()).not.toBeInTheDocument()
    await unlocked(true)
    expect(card()).not.toBeInTheDocument()
  })

  // Confirmed, the proof is on record and Rust stops asking: the next
  // biometric unlock's answer carries no `confirmPassword`.
  it('stays down after a confirmation, a lock and a biometric unlock', async () => {
    await offered()
    await submit('correct horse battery')
    expect(card()).not.toBeInTheDocument()

    locked()
    await unlocked()
    expect(card()).not.toBeInTheDocument()
  })
})
