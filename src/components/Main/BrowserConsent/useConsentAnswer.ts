import { useEffect, useState } from 'react'
import { ASSOCIATE_TIMEOUT_MS } from '@/api/browser'
import { closeConsentAsk } from '@/store'

export interface ConsentAnswer<A> {
  /** Send `reply`; ignored while an answer is on its way. */
  answer: (reply: A) => void
  /** An answer is on its way to Rust. */
  busy: boolean
  /** What Rust refused the last answer with, until the next one or `clearError`. */
  error: unknown
  clearError: () => void
}

/**
 * How every consent dialog answers its ask, and how long it stays up. The
 * answer goes to Rust, which is holding the client's request open for it, and
 * the dialog leaves once Rust has taken it — not before, so a refusal of the
 * answer itself (a step-up check that did not pass) is shown on the dialog it
 * is about, with the ask still up behind it, rather than lost behind a dialog
 * that has already gone. Only its own ask is closed: by the time Rust has
 * answered, the slot is free and a newer ask may be on screen. Rust gives up
 * on an ask after a minute whether or not it was answered, and the dialog
 * leaves on the same clock, so one left up never answers an ask already given
 * up on; its answer names the ask it was drawn for, so even one that outlives
 * its ask cannot hand a yes to the next.
 */
export function useConsentAnswer<A>(
  askId: string,
  respond: (reply: A) => Promise<void>
): ConsentAnswer<A> {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  useEffect(() => {
    const expiry = setTimeout(() => closeConsentAsk(askId), ASSOCIATE_TIMEOUT_MS)
    return () => clearTimeout(expiry)
  }, [askId])

  const answer = (reply: A) => {
    if (busy) return
    setBusy(true)
    setError(null)
    respond(reply).then(
      () => closeConsentAsk(askId),
      (err: unknown) => {
        setBusy(false)
        setError(err)
      }
    )
  }

  return { answer, busy, error, clearError: () => setError(null) }
}
