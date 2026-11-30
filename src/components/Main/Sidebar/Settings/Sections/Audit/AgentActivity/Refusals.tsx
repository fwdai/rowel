import { useTranslation } from 'react-i18next'
import type { AgentEvent } from '@/api/browser'
import SettingsGroup from '@/components/elements/SettingsGroup'
import EventList from './EventList'

// The last 7 days of refused requests, newest first, apart from what was
// used (`Events`), each with the reason it was refused.
export default function Refusals({ events }: { events: AgentEvent[] }) {
  const { t } = useTranslation()

  return (
    <SettingsGroup label={t('Refused requests')}>
      <EventList events={events} testid="settings-agent-refusal" />
    </SettingsGroup>
  )
}
