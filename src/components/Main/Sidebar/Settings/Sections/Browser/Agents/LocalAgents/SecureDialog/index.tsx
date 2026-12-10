import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { localAgentSecure, type LocalAgent } from '@/api/browser'
import { describeError } from '@/api/errors'
import { workspaceSetAgents } from '@/api/workspace'
import { refreshApp, selectActiveWorkspace, selectWorkspaces, useApp } from '@/store'
import Button from '@/components/elements/Button'
import DialogHeader from '@/components/elements/DialogHeader'
import Frame from '@/components/elements/Frame'
import Note from '@/components/elements/Note'
import AgentAccess from './AgentAccess'
import ServerChoice from './ServerChoice'

const TITLE_ID = 'secure-servers-title'

// The variables each server starts with ticked: those whose names read like
// a secret's, in the servers that can be secured at all.
const initial = (agent: LocalAgent) =>
  Object.fromEntries(
    agent.plaintext.map(server => [
      server.name,
      server.securable ? server.vars.filter(v => v.secret).map(v => v.name) : []
    ])
  )

/**
 * The servers of `agent` that keep keys in plain text, a box per variable,
 * and one button that secures every server with a box ticked. Rust reads the
 * values from the agent's file; the dialog only ever has their names. The
 * servers go one at a time, and each answer is the agents as they stand, so
 * a server secured before a failure leaves the list while the failure stays
 * up to be read. Desktop only, like the section.
 */
export default function SecureDialog({
  agent,
  days,
  sidecar,
  onAgents,
  onClose
}: {
  agent: LocalAgent
  /** The default length of a standing rule, from Settings. */
  days: number
  /** The command line tool is let in already, so a rule can be written for it. */
  sidecar: boolean
  onAgents: (agents: LocalAgent[]) => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  const [ticked, setTicked] = useState<Record<string, string[]>>(() => initial(agent))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const access = useApp(
    state => !!selectWorkspaces(state).find(w => w.id === selectActiveWorkspace(state))?.agents
  )
  const active = useApp(selectActiveWorkspace)

  const chosen = agent.plaintext.filter(server => server.securable && ticked[server.name]?.length)

  const tick = (server: string) => (name: string, on: boolean) =>
    setTicked(all => {
      const vars = all[server] ?? []
      return { ...all, [server]: on ? [...vars, name] : vars.filter(v => v !== name) }
    })

  const close = () => {
    if (!busy) onClose()
  }

  const run = async (work: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await work()
    } catch (reason) {
      setError(describeError(reason))
    } finally {
      setBusy(false)
    }
  }

  const turnOn = () =>
    void run(async () => {
      await workspaceSetAgents(active, true)
      await refreshApp()
    })

  const secure = () =>
    void run(async () => {
      for (const server of chosen) {
        // In the order its command line showed them, whatever order they were ticked in.
        const vars = server.vars.map(v => v.name).filter(name => ticked[server.name].includes(name))
        onAgents(await localAgentSecure(agent.id, server.name, vars))
      }
      onClose()
    })

  return (
    <Frame
      onClose={close}
      labelledBy={TITLE_ID}
      testid="settings-local-agent-secure"
      fit="content"
      className="flex max-h-[80vh] w-dialog flex-col"
      hideClose
    >
      <DialogHeader
        id={TITLE_ID}
        title={t('Secure servers')}
        description={agent.label}
        onClose={close}
        disabled={busy}
        className="px-5"
      />
      <div className="flex min-h-0 flex-col gap-4 overflow-y-auto px-5 py-4">
        {agent.plaintext.map(server => (
          <ServerChoice
            key={server.name}
            server={server}
            ticked={ticked[server.name] ?? []}
            disabled={busy}
            onTick={tick(server.name)}
          />
        ))}
      </div>
      <div className="px-5 pt-1 pb-4">
        {!access && <AgentAccess disabled={busy} onTurnOn={turnOn} />}
        {error && (
          <Note tone="bad" testid="settings-local-agent-secure-error" className="mb-2">
            {error}
          </Note>
        )}
        <Note>
          {t(
            'These servers start only while {{appName}} is unlocked and this lockbox is open.'
          )}{' '}
          {sidecar
            ? t('Each starts without asking for {{count}} days.', { count: days })
            : t('{{appName}} asks you to allow each the first time it starts.')}
        </Note>
        <div className="mt-4 flex justify-end">
          <Button
            size="md"
            disabled={!access || chosen.length === 0}
            loading={busy}
            onClick={secure}
            testid="settings-local-agent-secure-submit"
          >
            {t('Secure')}
          </Button>
        </div>
      </div>
    </Frame>
  )
}
