import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { agentGrantRespond, type AgentGrantAsk, type GrantAnswer } from '@/api/browser'
import { isTooManyAttempts } from '@/api/errors'
import { useRetryAfter } from '@/hooks/useRetryAfter'
import Frame from '@/components/elements/Frame'
import { useConsentAnswer } from '../useConsentAnswer'
import ItemPicker from './ItemPicker'
import Choices from './Choices'
import StepUp from './StepUp'
import Target from './Target'
import { targetText } from './targetText'
import { grantTitle } from './title'
import { clampDays } from './days'

const TITLE_ID = 'agent-grant-title'

/**
 * A client wants to use an item somewhere: the extension in agent mode or an
 * agent that wants the extension to log it in (a fill), or an agent that
 * wants a secret sent in requests to an API — in a header, as a token minted
 * from it in a header, or as data in the body — or given to one command
 * (env), or the SSH agent asking for a key's signature (sign). The dialog
 * names who asks and where
 * — and, for an agent, its own reason as text and, for a fill, the sign-out
 * that follows when it is done — offers the items when the policy admits
 * more than one (the first picked), and takes one of its answers: once, for
 * this run — offered only when the request named one — for N days, which
 * writes a standing rule and is offered for every mode but the body and for
 * every signature but one nothing vouched the purpose of, or no. Escape, the backdrop and the window's close count as a refusal, and
 * the answer goes back to Rust the one way every consent dialog's does
 * (`useConsentAnswer`). A step-up ask adds the verification Rust runs before
 * the yes counts: the biometric prompt, or the master password typed here and
 * sent with the answer — and emptied as it is sent, as a wrong one is retyped.
 * A check that does not pass is Rust's refusal of the yes, not of the ask:
 * the dialog stays up and says why, and the person may try again until the
 * ask's minute runs out, each wrong password counted against the lock
 * screen's backoff, whose countdown holds the yes back here as it does there.
 *
 * The card is no taller than the window leaves it, and everything in it,
 * the answers last, is one body that scrolls and breaks a word too long for
 * its line rather than letting it overflow: a tall ask
 * — a long reason, several items, the step-up, a long command line — never
 * pushes the answers out of reach, no text in it runs out of sight sideways,
 * and the answers are reached only past the whole of the place they are for.
 */
export default function GrantDialog({ ask }: { ask: AgentGrantAsk }) {
  const { t } = useTranslation()
  const [itemId, setItemId] = useState(ask.candidates[0]?.id ?? '')
  const [days, setDays] = useState(() => clampDays(ask.defaultStandingDays, 7))
  const [password, setPassword] = useState('')
  const [retryAfter, setRetryAfter] = useRetryAfter()

  const needsPassword = ask.stepUp && ask.verify === 'password'
  const { answer, busy, error, clearError } = useConsentAnswer(
    ask.id,
    (reply: GrantAnswer | null) => {
      const secret = reply && needsPassword ? password : undefined
      if (secret !== undefined) setPassword('')
      return agentGrantRespond(ask.id, reply, secret).catch((err: unknown) => {
        if (isTooManyAttempts(err)) setRetryAfter(err.retryAfterSecs)
        throw err
      })
    }
  )
  const typePassword = (typed: string) => {
    clearError()
    setPassword(typed)
  }
  const once = () => answer({ itemId, standingDays: null, forRun: false })
  const forRun = () => answer({ itemId, standingDays: null, forRun: true })
  const standing = () =>
    answer({
      itemId,
      standingDays: clampDays(days, ask.defaultStandingDays),
      forRun: false
    })
  const deny = () => answer(null)
  const picked = ask.candidates.find(candidate => candidate.id === itemId)
  const canAllow = !!picked && retryAfter <= 0 && (!needsPassword || password.length > 0)
  const secret = ask.mode !== 'fill' && ask.mode !== 'passkey'
  const target = targetText(ask.targets[0])
  const title = grantTitle(t, ask, target)

  return (
    <Frame
      onClose={deny}
      labelledBy={TITLE_ID}
      testid="agent-grant-dialog"
      fit="content"
      className="flex max-h-[80vh] w-dialog flex-col"
    >
      <div className="min-h-0 overflow-y-auto p-7 wrap-break-word" data-testid="agent-grant-body">
        <h2
          id={TITLE_ID}
          data-testid="agent-grant-title"
          className="text-lg font-semibold tracking-display"
        >
          {title}
        </h2>
        {/* An ask a Rowel Server routed here: the agent is the company's,
            and this app is the member's approval device for it. Said before
            anything else, since who is asking changes what the yes means. */}
        {ask.server && (
          <p className="mt-1.5 text-sm text-text2" data-testid="agent-grant-server">
            {t('Asked through {{server}}', { server: ask.server })}
          </p>
        )}
        <Target ask={ask} />
        {/* The agent's own words, shown as text and nothing more: a reason is
            for the user to weigh, never for the app to act on. */}
        {ask.reason && (
          <p className="mt-3 text-base text-text2" data-testid="agent-grant-reason">
            {t('Its reason: “{{reason}}”', { reason: ask.reason })}
          </p>
        )}
        {/* The sign-out is this device's browser's, and a server's grant fills
            nothing here, so the notice would warn of a sign-out that never
            comes. */}
        {ask.endsSession && !ask.server && (
          <p className="mt-3 text-sm text-text2" data-testid="agent-grant-ends-session">
            {t('When this grant ends, {{appName}} will sign the browser that filled it out of {{origin}} and the rest of its site.', {
              origin: target
            })}
          </p>
        )}

        {/* A secret request is covered whole: every item it named goes to
            the command or the request, so they are listed, not picked, and
            Rust ignores which id the answer carries. A site request offers
            the page's logins for one to be picked. */}
        {secret || ask.candidates.length === 1 ? (
          ask.candidates.map(candidate => (
            <p
              key={candidate.id}
              className="mt-4 text-base text-text"
              data-testid={`agent-grant-item-${candidate.id}`}
            >
              {candidate.title || t('Untitled')}
              {candidate.username && <span className="text-text2"> · {candidate.username}</span>}
            </p>
          ))
        ) : (
          <ItemPicker candidates={ask.candidates} value={itemId} onChange={setItemId} />
        )}

        {ask.stepUp && (
          <StepUp
            verify={ask.verify ?? 'password'}
            password={password}
            onPassword={typePassword}
            error={error}
            retryAfter={retryAfter}
            disabled={busy || retryAfter > 0}
          />
        )}

        <Choices
          mode={ask.mode}
          target={ask.targets[0]}
          several={ask.candidates.length > 1}
          days={days}
          onDays={setDays}
          disabled={!canAllow}
          busy={busy}
          runHours={ask.runHours}
          onOnce={once}
          onRun={forRun}
          onStanding={standing}
          onDeny={deny}
        />
      </div>
    </Frame>
  )
}
