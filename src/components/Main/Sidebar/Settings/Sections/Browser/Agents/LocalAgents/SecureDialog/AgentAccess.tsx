import { useTranslation } from 'react-i18next'
import Note from '@/components/elements/Note'
import AgentsToggle from '../../../../Workspaces/WorkspaceForm/AgentsToggle'

// While the open lockbox's agent access is off, `rowel run` is refused every
// item in it, so a secured server would not start: the dialog says so above
// the lockbox's own switch, the one its edit form has.
export default function AgentAccess({
  disabled,
  onTurnOn
}: {
  disabled: boolean
  onTurnOn: () => void
}) {
  const { t } = useTranslation()

  return (
    <div className="mb-3 rounded-sm bg-tile p-3" data-testid="settings-local-agent-secure-access">
      <Note className="mb-2.5">
        {t('Agents cannot use items in this lockbox yet, so these servers would not start.')}
      </Note>
      <AgentsToggle
        value={false}
        onChange={on => on && onTurnOn()}
        disabled={disabled}
        testidPrefix="settings-local-agent-secure"
      />
    </div>
  )
}
