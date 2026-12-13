import { useTranslation } from 'react-i18next'
import type { AgentGrantAsk } from '@/api/browser'

/**
 * What would happen if the user says yes, in one line per mode — and, for a
 * command, the line itself verbatim in a block, since that is the one process
 * the value goes to and the person should read what it is before allowing.
 * The block wraps anywhere and keeps every space, so no part of the line runs
 * out of sight sideways and a run of padding shows as the gap it is; it grows
 * with the line, which Rust bounds, and the dialog's body scrolls past it to
 * the answers. For a request it says where in the request the value goes,
 * since that is what the grant covers: a header, which the API reads as the
 * caller's credential, or the body, which it takes as data it may keep or pass
 * on. For a token it says what goes in the header instead: a short-lived
 * token from the item's token URL, the key itself staying in the app — or,
 * for an ask a Rowel Server routed, where the server holds the key, only
 * that the agent sees neither. For an SSH signature it says who asks — the
 * program's name, which is what it calls itself and no more — and that only a
 * signature goes out; for a sign-in to a host the title calls by a name, it
 * also gives the host key's fingerprint, since the name is what the user's
 * known_hosts says and the key is what a rule would be for.
 */
export default function Target({ ask }: { ask: AgentGrantAsk }) {
  const { t } = useTranslation()
  const target = ask.targets[0]

  if (ask.mode === 'env') {
    return (
      <>
        <p className="mt-1.5 text-base text-text2">
          {t(
            'The value goes into the environment of that one command only, and its output is checked for it.'
          )}
        </p>
        <pre
          className="mt-3 rounded-md bg-field px-3 py-2 font-mono text-sm text-text whitespace-break-spaces wrap-anywhere"
          data-testid="agent-grant-command"
        >
          {target?.kind === 'command' ? target.line : ''}
        </pre>
      </>
    )
  }
  if (ask.mode === 'header') {
    return (
      <p className="mt-1.5 text-base text-text2" data-testid="agent-grant-placement">
        {t(
          'The proxy puts the value into a header of the request on the way out, and nowhere else in it; the agent never sees it.'
        )}
      </p>
    )
  }
  if (ask.mode === 'token') {
    return (
      <p className="mt-1.5 text-base text-text2" data-testid="agent-grant-placement">
        {ask.server
          ? t(
              "The proxy puts a short-lived token from the item's token URL into a header of the request on the way out; the agent never sees it or the key."
            )
          : t(
              "The proxy puts a short-lived token from the item's token URL into a header of the request on the way out; the key stays in {{appName}}, and the agent never sees either."
            )}
      </p>
    )
  }
  if (ask.mode === 'sign') {
    return (
      <>
        <p className="mt-1.5 text-base text-text2" data-testid="agent-grant-placement">
          {t('Asked by {{client}}. It gets one signature; the key stays in {{appName}}.', {
            client: ask.clientName
          })}
        </p>
        {target?.kind === 'sshLogin' && target.host !== target.hostKey && (
          <p className="mt-1.5 text-sm text-text2 wrap-anywhere" data-testid="agent-grant-host-key">
            {t(
              "The host's key is {{fingerprint}}. A rule is kept for that key, whatever name the host goes by.",
              { fingerprint: target.hostKey }
            )}
          </p>
        )}
      </>
    )
  }
  if (ask.mode === 'body') {
    return (
      <p className="mt-1.5 text-base text-text2" data-testid="agent-grant-placement">
        {t(
          'The proxy puts the value into the body of the request, where the API receives it as data and may keep it or pass it on. Allow this only for an endpoint that takes the secret itself, such as a token exchange. The agent never sees it.'
        )}
      </p>
    )
  }
  return (
    <p className="mt-1.5 text-base text-text2">
      {t('It would fill the login through the browser extension, as you would yourself.')}
    </p>
  )
}
