import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { AgentEvent } from '@/api/browser'
import { TEXT_LINK } from '@/components/elements/tokens'
import EventRow from './EventRow'

// A week of agent use is a few rows for most people and a few hundred for a
// busy one; the first screen shows this many and the rest wait behind one
// link, so the card below is not pushed off the pane.
const FIRST = 20

// Rows of the log, newest first, as `testid`; the link to the rest is
// `${testid}s-all`.
export default function EventList({ events, testid }: { events: AgentEvent[]; testid: string }) {
  const { t } = useTranslation()
  const [all, setAll] = useState(false)
  const shown = all ? events : events.slice(0, FIRST)

  return (
    <>
      {/* An altered copy is kept beside its original under the same id,
          so the id alone does not name a row of this list. */}
      {shown.map((event, index) => (
        <EventRow key={`${event.id}:${index}`} event={event} testid={testid} />
      ))}
      {!all && events.length > FIRST && (
        <div className="px-4 py-3.5">
          <button
            type="button"
            data-testid={`${testid}s-all`}
            onClick={() => setAll(true)}
            className={`text-base ${TEXT_LINK}`}
          >
            {t('Show all {{total}}', { total: events.length })}
          </button>
        </div>
      )}
    </>
  )
}
