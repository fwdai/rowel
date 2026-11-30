import { useTranslation } from 'react-i18next'
import type { AgentEvent } from '@/api/browser'
import Note from '@/components/elements/Note'
import SettingsGroup from '@/components/elements/SettingsGroup'
import EventList from './EventList'

// The last 7 days of what was used and what was exposed, newest first.
// Refusals have a card of their own (`Refusals`): a client is refused as
// often as it asks, and uses only under a yes, so however many refusals there
// are, none of them pushes a use or an exposure off this one. `refused` says
// whether there were any, so the empty state does not call a week of
// refusals no activity.
export default function Events({ events, refused }: { events: AgentEvent[]; refused: boolean }) {
  const { t } = useTranslation()

  return (
    <SettingsGroup label={t('Agent activity')}>
      {events.length === 0 ? (
        <Note testid="settings-agent-activity-empty" className="px-4 py-3.5">
          {refused
            ? t('Nothing was used or exposed in the last 7 days')
            : t('No agent activity in the last 7 days')}
        </Note>
      ) : (
        <EventList events={events} testid="settings-agent-event" />
      )}
    </SettingsGroup>
  )
}
