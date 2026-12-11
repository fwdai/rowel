import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import {
  localAgentConnect,
  localAgentDisconnect,
  localAgentsStatus,
  type LocalAgent
} from '@/api/browser'
import { describeError } from '@/api/errors'
import { useLatestRequest } from '@/hooks/useLatestRequest'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import SettingsGroup from '@/components/elements/SettingsGroup'
import SettingsRow from '@/components/elements/SettingsRow'
import { SshGlyph } from '@/components/Main/icons'
import Plaintext from './Plaintext'
import SecureDialog from './SecureDialog'

const state = (t: TFunction, agent: LocalAgent) =>
  agent.connected ? t('Connected') : agent.detected ? t('Not connected') : t('Not found')

// A connected agent's row has a line under it when some of its servers keep
// keys in plain text, or once some start through Rowel.
const hasLine = (agent: LocalAgent) =>
  agent.connected && (agent.plaintext.length > 0 || agent.secured > 0)

// The agents Rust knows how to connect to the command line tool, one row
// each: Connect registers the MCP server and the hooks with the agent, in the
// agent's own config, and Disconnect takes them out again. A connected agent
// whose servers keep keys in plain text offers to secure them. Which agents
// there are, and how each stands, is Rust's to say, read when the section
// opens and coming back with every change.
export default function LocalAgents({ days, sidecar }: { days: number; sidecar: boolean }) {
  const { t } = useTranslation()
  const [agents, setAgents] = useState<LocalAgent[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [securing, setSecuring] = useState<string | null>(null)
  const begin = useLatestRequest()

  useEffect(() => {
    const current = begin()
    localAgentsStatus()
      .then(list => current() && setAgents(list))
      .catch(() => current() && setAgents([]))
  }, [begin])

  const act = (request: () => Promise<LocalAgent[]>) => {
    const current = begin()
    setBusy(true)
    request()
      .then(list => {
        if (!current()) return
        setAgents(list)
        setError(null)
      })
      .catch(reason => current() && setError(describeError(reason)))
      .finally(() => current() && setBusy(false))
  }

  if (!agents?.length) return null
  const target = agents.find(agent => agent.id === securing)

  return (
    <SettingsGroup label={t('AI agents')}>
      {agents.map(agent => (
        <SettingsRow
          key={agent.id}
          testid={`settings-local-agent-${agent.id}`}
          label={agent.label}
          icon={<SshGlyph />}
          iconActive={agent.connected}
          description={state(t, agent)}
          control={
            agent.connected ? (
              <Button
                size="md"
                disabled={busy}
                onClick={() => act(() => localAgentDisconnect(agent.id))}
                testid={`settings-local-agent-${agent.id}-disconnect`}
              >
                {t('Disconnect')}
              </Button>
            ) : agent.detected ? (
              <Button
                size="md"
                disabled={busy}
                onClick={() => act(() => localAgentConnect(agent.id))}
                testid={`settings-local-agent-${agent.id}-connect`}
              >
                {t('Connect')}
              </Button>
            ) : undefined
          }
        >
          {hasLine(agent) && (
            <Plaintext agent={agent} disabled={busy} onSecure={() => setSecuring(agent.id)} />
          )}
        </SettingsRow>
      ))}
      {error && (
        <Note tone="bad" testid="settings-local-agents-error" className="px-4 py-3.5">
          {error}
        </Note>
      )}
      {target && target.plaintext.length > 0 && (
        <SecureDialog
          agent={target}
          days={days}
          sidecar={sidecar}
          onAgents={setAgents}
          onClose={() => setSecuring(null)}
        />
      )}
    </SettingsGroup>
  )
}
