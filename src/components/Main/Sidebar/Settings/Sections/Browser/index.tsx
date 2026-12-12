import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  browserForgetClient,
  browserSetDrivenByAgent,
  browserSetAgentsEnabled,
  browserSetAgentsStandingDays,
  browserSetEnabled,
  browserSetKeepassxcCompat,
  browserSetSshAgentEnabled,
  browserStatus,
  type BrowserStatus
} from '@/api/browser'
import { describeError } from '@/api/errors'
import { useLatestRequest } from '@/hooks/useLatestRequest'
import { useUi } from '@/store'
import Note from '@/components/elements/Note'
import SettingsGroup from '@/components/elements/SettingsGroup'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { ExtensionGlyph, LinkGlyph } from '@/components/Main/icons'
import Browsers from './Browsers'
import Clients from './Clients'
import Agents from './Agents'
import Rules from './Agents/Rules'
import Grants from './Agents/Grants'
import SshAgent from './SshAgent'

// Settings › Browser & agents. The status is Rust's, read on the way in and
// replaced by the answer to every change, so nothing here is kept in a store.
// The rules and the grants are listed while either switch that asks for them
// is on — Agents, or the SSH agent's — and not otherwise: with both off
// nothing answers, so there is nothing to list.
export default function Browser() {
  const { t } = useTranslation()
  const [status, setStatus] = useState<BrowserStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  // A forget can land after a toggle that started later; only the newest
  // answer is the status as it stands.
  const begin = useLatestRequest()
  const load = useCallback(
    (request: () => Promise<BrowserStatus>) => {
      const current = begin()
      return request()
        .then(next => {
          if (!current()) return
          setStatus(next)
          setError(null)
        })
        .catch(reason => current() && setError(describeError(reason)))
    },
    [begin]
  )

  // On the way in, and again whenever the consent dialog lets an extension in
  // behind this section's back (`browser:clients`). A refresh that arrives
  // while a change is in flight waits for it: taken at once it would be the
  // latest request, could read the status from before the change committed,
  // and would then have the change's own answer thrown away as stale.
  const inFlight = useRef(false)
  const refreshAfter = useRef(false)
  const clientsSeq = useUi(state => state.browserClientsSeq)
  useEffect(() => {
    if (inFlight.current) refreshAfter.current = true
    else void load(browserStatus)
  }, [load, clientsSeq])

  // One change at a time: the toggles and every Forget button wait for the
  // answer in flight, so two forgets cannot cross and leave the earlier one's
  // client on screen.
  const change = (request: () => Promise<BrowserStatus>) => {
    inFlight.current = true
    setBusy(true)
    void load(request).finally(() => {
      inFlight.current = false
      setBusy(false)
      if (refreshAfter.current) {
        refreshAfter.current = false
        void load(browserStatus)
      }
    })
  }
  const toggle = (enabled: boolean) => change(() => browserSetEnabled(enabled))
  const toggleCompat = (enabled: boolean) => change(() => browserSetKeepassxcCompat(enabled))
  const toggleAgents = (enabled: boolean) => change(() => browserSetAgentsEnabled(enabled))
  const setDays = (days: number) => change(() => browserSetAgentsStandingDays(days))
  const toggleSshAgent = (enabled: boolean) => change(() => browserSetSshAgentEnabled(enabled))
  const forget = (key: string) => change(() => browserForgetClient(key))
  const markDriven = (key: string, driven: boolean) =>
    change(() => browserSetDrivenByAgent(key, driven))

  const enabled = !!status?.enabled
  const compat = !!status?.keepassxcCompat
  const label = t('Fill logins in your browser')
  const compatLabel = t('Also work with the KeePassXC-Browser extension')

  return (
    <>
      <SettingsGroup label={t('Autofill')}>
        <SettingsRow
          label={label}
          icon={<ExtensionGlyph />}
          iconActive={enabled}
          description={t(
            "{{appName}} fills logins through its own browser extension, or through KeePassXC-Browser as a fallback. Install one from your browser's store, then turn this on."
          )}
          control={
            <Toggle
              name="browser"
              checked={enabled}
              disabled={!status || busy}
              onChange={toggle}
              aria-label={label}
              testid="settings-browser-toggle"
            />
          }
        >
          {error && (
            <Note tone="bad" testid="settings-browser-error">
              {error}
            </Note>
          )}
        </SettingsRow>
        {/* What the choice does is only written while the host is on, so the
            row waits for it; the choice itself is kept either way. */}
        <SettingsRow
          label={compatLabel}
          icon={<LinkGlyph />}
          iconActive={enabled && compat}
          description={t(
            'Lets the stock KeePassXC-Browser extension connect too. A browser KeePassXC itself is registered with stays with KeePassXC.'
          )}
          control={
            <Toggle
              name="keepassxcCompat"
              checked={compat}
              disabled={!status || busy || !enabled}
              onChange={toggleCompat}
              aria-label={compatLabel}
              testid="settings-browser-keepassxc-toggle"
            />
          }
        />
      </SettingsGroup>
      {status && (
        <>
          <Agents agents={status.agents} busy={busy} onToggle={toggleAgents} onDays={setDays} />
          <SshAgent sshAgent={status.sshAgent} busy={busy} onToggle={toggleSshAgent} />
          {(status.agents.enabled || status.sshAgent.enabled) && (
            <>
              <Rules />
              <Grants />
            </>
          )}
          <Browsers browsers={status.browsers} enabled={enabled} />
          <Clients
            clients={status.clients}
            busy={busy}
            onDriven={markDriven}
            onForget={forget}
          />
        </>
      )}
    </>
  )
}
