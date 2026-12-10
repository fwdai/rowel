import { useTranslation } from 'react-i18next'
import { openInLockbox, showNotice } from '@/store'
import { describeError } from '@/api/errors'
import { workspaceLabel } from '@/lib/workspace'
import Row from './Row'
import Section from './Section'
import { useOtherMatches } from './useOtherMatches'

// Under the open lockbox's results, what the same search finds in the others:
// a section per lockbox with matches. Choosing a row switches to its lockbox
// and opens it there.
export default function OtherLockboxes() {
  const { t } = useTranslation()
  const groups = useOtherMatches()
  if (groups.length === 0) return null

  const open = (lockbox: string, entry: string) =>
    openInLockbox(lockbox, entry).catch((err: unknown) => showNotice(describeError(err)))

  return (
    <div data-testid="other-lockboxes" className="pb-6">
      {groups.map(({ lockbox, entries }) => {
        const label = workspaceLabel(lockbox, t)
        return (
          <Section key={lockbox.id} lockbox={lockbox} label={label} count={entries.length}>
            {entries.map(entry => (
              <Row
                key={entry.id}
                entry={entry}
                lockbox={label}
                onOpen={() => void open(lockbox.id, entry.id)}
              />
            ))}
          </Section>
        )
      })}
    </div>
  )
}
