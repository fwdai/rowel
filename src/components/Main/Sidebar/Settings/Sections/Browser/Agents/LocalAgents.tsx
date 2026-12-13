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

const state = (t: TFunction, agent: LocalAgent) =>
  agent.connected ? t('Connected') : agent.detected ? t('Not connected') : t('Not found')

// The agents Rust knows how to connect to the command line tool's MCP
// server, one row each: Connect registers the server with the agent, in the
// agent's own config, and Disconnect takes it out again. Which agents there
// are, and how each stands, is Rust's to say and comes back with every
// change.
export default function LocalAgents() {
  const { t } = useTranslation()
  const [agents, setAgents] = useState<LocalAgent[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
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
        />
      ))}
      {error && (
        <Note tone="bad" testid="settings-local-agents-error" className="px-4 py-3.5">
          {error}
        </Note>
      )}
    </SettingsGroup>
  )
}
