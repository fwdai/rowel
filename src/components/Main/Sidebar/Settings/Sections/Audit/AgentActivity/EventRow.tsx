import { useTranslation } from 'react-i18next'
import type { AgentEvent } from '@/api/browser'
import { useDates } from '@/hooks/useDates'
import Chip from '@/components/elements/Chip'
import SettingsRow from '@/components/elements/SettingsRow'
import { modeWords } from '../../Browser/Agents/mode'
import { actorWords, outcomeWords } from './words'

// One row of the log: what was used, by whom, where, and how it went. The
// row is the item when the lockbox still has it, else the place the use was
// headed for — a denied fill names the site even when no item was ever picked.
export default function EventRow({ event, testid }: { event: AgentEvent; testid: string }) {
  const { t } = useTranslation()
  const { dateTime } = useDates()
  const kind = actorWords(t, event.actorKind)
  const who = event.actorName ? `${event.actorName} (${kind})` : kind

  return (
    <SettingsRow
      testid={testid}
      label={event.itemTitle ?? event.target ?? t('Untitled')}
      description={[
        dateTime(new Date(event.tsMs).toISOString()),
        who,
        event.itemTitle ? event.target : null,
        event.mode && modeWords(t, event.mode)
      ]
        .filter(Boolean)
        .join(' · ')}
      control={
        <Chip tone={event.event === 'used' ? 'good' : 'bad'} testid="settings-agent-event-outcome">
          {outcomeWords(t, event)}
        </Chip>
      }
    />
  )
}
