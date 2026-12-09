import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { browserFillRespond, type FillAsk } from '@/api/browser'
import { isTooManyAttempts } from '@/api/errors'
import { useRetryAfter } from '@/hooks/useRetryAfter'
import Frame from '@/components/elements/Frame'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import { useConsentAnswer } from '../useConsentAnswer'
import StepUp from '../StepUp'
import ItemChoice from './ItemChoice'
import { fillCopy } from './copy'

const TITLE_ID = 'browser-fill-title'

/**
 * A page wants a card or an address for its form, through the browser
 * extension. The dialog names the page by its origin and the extension it
 * came through, lists the open lockbox's items of that kind with nothing
 * picked, and takes a pick and Allow, or Deny; with none to list it says so
 * and offers only Close. Rust sends the page the picked item's values for its
 * form's fields and nothing else, and nothing at all for any other answer.
 * A card's yes takes the step-up check, run by Rust before anything is
 * released: the biometric prompt, or the master password typed here and sent
 * with the answer — and emptied as it is sent. A check that does not pass
 * leaves the dialog up and says why, each wrong password counted against the
 * lock screen's backoff, whose countdown holds the yes back here as there.
 * Escape, the backdrop and the close button count as a refusal, and the
 * answer goes back the one way every consent dialog's does
 * (`useConsentAnswer`).
 */
export default function FillDialog({ ask }: { ask: FillAsk }) {
  const { t } = useTranslation()
  const [itemId, setItemId] = useState('')
  const [password, setPassword] = useState('')
  const [retryAfter, setRetryAfter] = useRetryAfter()

  const empty = ask.candidates.length === 0
  const needsPassword = ask.stepUp && ask.verify === 'password'
  const { answer, busy, error, clearError } = useConsentAnswer(ask.id, (reply: string | null) => {
    const secret = reply && needsPassword ? password : undefined
    if (secret !== undefined) setPassword('')
    return browserFillRespond(ask.id, reply, secret).catch((err: unknown) => {
      if (isTooManyAttempts(err)) setRetryAfter(err.retryAfterSecs)
      throw err
    })
  })
  const typePassword = (typed: string) => {
    clearError()
    setPassword(typed)
  }
  const pick = (id: string) => {
    clearError()
    setItemId(id)
  }
  const allow = () => answer(itemId)
  const deny = () => answer(null)
  const picked = ask.candidates.some(candidate => candidate.id === itemId)
  const canAllow = picked && retryAfter <= 0 && (!needsPassword || password.length > 0)
  const copy = fillCopy(t, ask)

  return (
    <Frame
      onClose={deny}
      labelledBy={TITLE_ID}
      testid="browser-fill-dialog"
      fit="content"
      className="flex max-h-[80vh] w-dialog flex-col"
    >
      <div className="min-h-0 overflow-y-auto p-7 wrap-break-word" data-testid="browser-fill-body">
        <h2
          id={TITLE_ID}
          data-testid="browser-fill-title"
          className="text-lg font-semibold tracking-display"
        >
          {copy.title}
        </h2>
        <p className="mt-1 text-sm text-text2" data-testid="browser-fill-requested-by">
          {t('Requested by {{name}}', { name: ask.requestedBy.name })}
        </p>

        {empty ? (
          <Note className="mt-4" testid="browser-fill-empty">
            {copy.empty}
          </Note>
        ) : (
          <>
            <p className="mt-3 text-base text-text2">{copy.hint}</p>
            <ItemChoice ask={ask} untitled={copy.untitled} value={itemId} onChange={pick} />
            {ask.stepUp && (
              <StepUp
                verify={ask.verify ?? 'password'}
                password={password}
                onPassword={typePassword}
                error={error}
                retryAfter={retryAfter}
                disabled={busy || retryAfter > 0}
                passwordNote={t(
                  'This card needs a second check: your master password, before it is filled.'
                )}
                testid="browser-fill"
              />
            )}
          </>
        )}

        <div className="mt-5 flex items-center gap-2">
          {empty ? (
            <Button size="md" onClick={deny} disabled={busy} testid="browser-fill-close">
              {t('Close')}
            </Button>
          ) : (
            <>
              <Button
                size="md"
                onClick={allow}
                disabled={!canAllow || busy}
                testid="browser-fill-allow"
              >
                {t('Allow')}
              </Button>
              <Button
                variant="pale"
                size="md"
                onClick={deny}
                disabled={busy}
                testid="browser-fill-deny"
              >
                {t('Deny')}
              </Button>
            </>
          )}
        </div>
      </div>
    </Frame>
  )
}
