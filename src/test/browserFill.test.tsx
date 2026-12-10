import { describe, it, expect, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { EVENTS } from '@/api/events'
import { ASSOCIATE_TIMEOUT_MS, type FillAsk } from '@/api/browser'
import BrowserConsent from '@/components/Main/BrowserConsent'
import { useUi } from '@/store'
import { clearSession } from '@/store/app'
import { subscribeToEvents } from '@/store/events'
import { calls, mockCommandOnce } from './ipc'
import { emitEvent } from './events'

/** Chrome asks for a card for shop.example's checkout; the lockbox holds two. */
const CARD_ASK: FillAsk = {
  id: 'fill-1',
  kind: 'card',
  origin: 'https://shop.example',
  requestedBy: { kind: 'extension', name: 'Work Chrome' },
  candidates: [
    { id: 'visa', title: 'Visa', cardBrand: 'visa', last4: '4242' },
    { id: 'amex', title: '', last4: '0005' }
  ],
  stepUp: true,
  verify: 'biometric'
}

const ADDRESS_ASK: FillAsk = {
  id: 'fill-2',
  kind: 'address',
  origin: 'https://shop.example',
  requestedBy: { kind: 'extension', name: 'Work Chrome' },
  candidates: [{ id: 'home', title: 'Home' }],
  stepUp: false
}

describe('the card and address fill dialog', () => {
  const ask = async (payload: FillAsk = CARD_ASK) => {
    subscribeToEvents()
    render(<BrowserConsent />)
    act(() => emitEvent(EVENTS.browserFill, payload))
    return screen.findByTestId('browser-fill-dialog')
  }

  // The site and the extension are named, and the cards are listed with
  // their kind's own row — title, or the kind's word for none, and the last
  // four digits — with none picked, so Allow waits for the person's choice.
  it('names the site and lists the cards by their last four, with none picked', async () => {
    const dialog = await ask()
    expect(dialog).toHaveAttribute('aria-labelledby', 'browser-fill-title')
    expect(screen.getByTestId('browser-fill-title')).toHaveTextContent(
      'Fill a card on https://shop.example?'
    )
    expect(screen.getByTestId('browser-fill-requested-by')).toHaveTextContent(
      'Requested by Work Chrome'
    )
    const visa = screen.getByTestId('browser-fill-item-visa')
    expect(visa).toHaveAttribute('role', 'radio')
    expect(visa).toHaveAttribute('aria-checked', 'false')
    expect(visa).toHaveTextContent('Visa')
    expect(visa).toHaveTextContent('•••• 4242')
    expect(screen.getByTestId('browser-fill-item-amex')).toHaveTextContent(
      'Untitled credit card'
    )
    expect(screen.getByRole('radiogroup', { name: 'Credit card' })).toBeInTheDocument()
    expect(screen.getByTestId('browser-fill-allow')).toBeDisabled()
    expect(screen.getByTestId('browser-fill-deny')).toBeEnabled()
  })

  // A card takes the biometric check, which Rust runs once the person has
  // picked and allowed: the dialog announces it and sends no password.
  it('sends the card picked once allowed, with the biometric check announced', async () => {
    await ask()
    expect(screen.getByTestId('browser-fill-step-up-note')).toHaveTextContent('Touch ID')
    expect(screen.queryByTestId('browser-fill-password')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('browser-fill-item-amex'))
    expect(screen.getByTestId('browser-fill-item-amex')).toHaveAttribute('aria-checked', 'true')
    await userEvent.click(screen.getByTestId('browser-fill-allow'))

    expect(calls('browser_fill_respond')).toEqual([{ id: 'fill-1', itemId: 'amex' }])
    await waitFor(() =>
      expect(screen.queryByTestId('browser-fill-dialog')).not.toBeInTheDocument()
    )
  })

  // The list is a radio group the keyboard reaches with nothing picked, and
  // the arrows pick as they move.
  it('can be picked with the keyboard', async () => {
    await ask()
    const first = screen.getByTestId('browser-fill-item-visa')
    expect(first).toHaveAttribute('tabindex', '0')
    first.focus()
    await userEvent.keyboard('{ArrowDown}')
    expect(screen.getByTestId('browser-fill-item-amex')).toHaveAttribute('aria-checked', 'true')
    await userEvent.keyboard('{ArrowUp}')
    expect(first).toHaveAttribute('aria-checked', 'true')
    expect(screen.getByTestId('browser-fill-allow')).toBeEnabled()
  })

  it('sends null on Deny, and on Escape', async () => {
    await ask()
    await userEvent.click(screen.getByTestId('browser-fill-item-visa'))
    await userEvent.click(screen.getByTestId('browser-fill-deny'))
    expect(calls('browser_fill_respond')).toEqual([{ id: 'fill-1', itemId: null }])

    await waitFor(() =>
      expect(screen.queryByTestId('browser-fill-dialog')).not.toBeInTheDocument()
    )
    act(() => emitEvent(EVENTS.browserFill, { ...CARD_ASK, id: 'fill-3' }))
    await screen.findByTestId('browser-fill-dialog')
    await userEvent.keyboard('{Escape}')
    expect(calls('browser_fill_respond')).toEqual([
      { id: 'fill-1', itemId: null },
      { id: 'fill-3', itemId: null }
    ])
  })

  // Where there is no biometric, the master password is typed here and sent
  // with the answer; a wrong one is Rust's refusal of the yes, not of the
  // ask, so the dialog stays up, says so and takes the retry.
  it('keeps a card ask up after a wrong master password, and sends the retry', async () => {
    mockCommandOnce('browser_fill_respond', () =>
      Promise.reject({ kind: 'invalidPassword', message: 'invalid master password' })
    )
    await ask({ ...CARD_ASK, id: 'fill-4', verify: 'password' })
    expect(screen.getByTestId('browser-fill-step-up-note')).toHaveTextContent(
      'This card needs a second check: your master password, before it is filled.'
    )
    await userEvent.click(screen.getByTestId('browser-fill-item-visa'))
    expect(screen.getByTestId('browser-fill-allow')).toBeDisabled()
    await userEvent.type(screen.getByTestId('browser-fill-password'), 'hunter3')
    await userEvent.click(screen.getByTestId('browser-fill-allow'))

    expect(await screen.findByTestId('browser-fill-step-up-error')).toHaveTextContent(
      'Incorrect Master Password'
    )
    expect(screen.getByTestId('browser-fill-dialog')).toBeInTheDocument()
    expect(useUi.getState().consentAsk?.ask.id).toBe('fill-4')
    expect(screen.getByTestId('browser-fill-password')).toHaveValue('')

    await userEvent.type(screen.getByTestId('browser-fill-password'), 'hunter2')
    await userEvent.click(screen.getByTestId('browser-fill-allow'))
    await waitFor(() =>
      expect(screen.queryByTestId('browser-fill-dialog')).not.toBeInTheDocument()
    )
    expect(calls('browser_fill_respond')).toEqual([
      { id: 'fill-4', itemId: 'visa', password: 'hunter3' },
      { id: 'fill-4', itemId: 'visa', password: 'hunter2' }
    ])
  })

  it('keeps a card ask up when the biometric check fails, and holds the yes back in the backoff', async () => {
    mockCommandOnce('browser_fill_respond', () =>
      Promise.reject({ kind: 'other', message: 'biometric authentication failed' })
    )
    await ask()
    await userEvent.click(screen.getByTestId('browser-fill-item-visa'))
    await userEvent.click(screen.getByTestId('browser-fill-allow'))
    expect(await screen.findByTestId('browser-fill-step-up-error')).toHaveTextContent(
      'Touch ID did not confirm it was you. Try again, or deny.'
    )
    expect(screen.getByTestId('browser-fill-dialog')).toBeInTheDocument()

    mockCommandOnce('browser_fill_respond', () =>
      Promise.reject({ kind: 'tooManyAttempts', message: 'too many', retryAfterSecs: 30 })
    )
    act(() => emitEvent(EVENTS.browserFill, { ...CARD_ASK, id: 'fill-5', verify: 'password' }))
    await userEvent.click(await screen.findByTestId('browser-fill-item-visa'))
    await userEvent.type(screen.getByTestId('browser-fill-password'), 'guess')
    await userEvent.click(screen.getByTestId('browser-fill-allow'))
    expect(await screen.findByTestId('browser-fill-step-up-error')).toHaveTextContent(
      'Too many failed attempts. Try again in 30s'
    )
    expect(screen.getByTestId('browser-fill-allow')).toBeDisabled()
    expect(screen.getByTestId('browser-fill-deny')).toBeEnabled()
  })

  // An address takes no second check: the pick and Allow are the answer.
  it('sends the address picked, with no second check', async () => {
    await ask(ADDRESS_ASK)
    expect(screen.getByTestId('browser-fill-title')).toHaveTextContent(
      'Fill an address on https://shop.example?'
    )
    expect(screen.queryByTestId('browser-fill-step-up')).not.toBeInTheDocument()
    expect(screen.getByTestId('browser-fill-item-home')).toHaveTextContent('Home')
    expect(screen.getByTestId('browser-fill-item-home')).toHaveTextContent('Address')
    expect(screen.getByTestId('browser-fill-allow')).toBeDisabled()

    await userEvent.click(screen.getByTestId('browser-fill-item-home'))
    await userEvent.click(screen.getByTestId('browser-fill-allow'))
    expect(calls('browser_fill_respond')).toEqual([{ id: 'fill-2', itemId: 'home' }])
  })

  // With nothing of the kind in the lockbox the dialog says so, offers only
  // Close, and Close is a refusal: the page learns nothing from it.
  it('says when the lockbox holds none and offers only to close', async () => {
    await ask({ ...CARD_ASK, id: 'fill-6', candidates: [] })
    expect(screen.getByTestId('browser-fill-empty')).toHaveTextContent(
      'There are no cards in this lockbox.'
    )
    expect(screen.queryByTestId('browser-fill-allow')).not.toBeInTheDocument()
    expect(screen.queryByTestId('browser-fill-deny')).not.toBeInTheDocument()
    expect(screen.queryByTestId('browser-fill-step-up')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('browser-fill-close'))
    expect(calls('browser_fill_respond')).toEqual([{ id: 'fill-6', itemId: null }])

    await waitFor(() =>
      expect(screen.queryByTestId('browser-fill-dialog')).not.toBeInTheDocument()
    )
    act(() => emitEvent(EVENTS.browserFill, { ...ADDRESS_ASK, id: 'fill-7', candidates: [] }))
    expect(await screen.findByTestId('browser-fill-empty')).toHaveTextContent(
      'An address is a custom item made from the Address template.'
    )
  })

  it('leaves on its own once Rust has given up on the ask', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      await ask()
      act(() => {
        vi.advanceTimersByTime(ASSOCIATE_TIMEOUT_MS)
      })
      expect(screen.queryByTestId('browser-fill-dialog')).not.toBeInTheDocument()
      expect(calls('browser_fill_respond')).toEqual([])
    } finally {
      vi.useRealTimers()
    }
  })

  it('is gone once the vault locks, and a newer ask of any kind replaces it', async () => {
    await ask()
    act(() =>
      emitEvent(EVENTS.browserAssociate, {
        id: 'ask-9',
        key: 'a'.repeat(43) + '=',
        kind: 'extension'
      })
    )
    expect(screen.queryByTestId('browser-fill-dialog')).not.toBeInTheDocument()
    expect(screen.getByTestId('browser-associate-modal')).toBeInTheDocument()

    act(() => emitEvent(EVENTS.browserFill, { ...CARD_ASK, id: 'fill-8' }))
    await screen.findByTestId('browser-fill-dialog')
    act(() => clearSession())
    expect(screen.queryByTestId('browser-fill-dialog')).not.toBeInTheDocument()
    expect(calls('browser_fill_respond')).toEqual([])
  })
})
