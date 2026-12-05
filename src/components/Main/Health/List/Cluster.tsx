import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { EntryMeta } from '@/api/types'
import { LABEL } from '@/components/elements/tokens'
import Item from '../../Body/List/Item'

// The entries that share one password, under a quiet caption that says so:
// the label face and a hairline running out to the edge, so the runs read
// apart without a card around each. A group inside the listbox, named by its
// caption, so a screen reader hears which rows belong together. A run of one
// is an entry the audit calls reused with no other known to share it (theirs
// rewritten and not yet audited, or no group given), and says only that.
export default function Cluster({ entries }: { entries: EntryMeta[] }) {
  const { t } = useTranslation()
  const id = useId()

  return (
    <div role="group" aria-labelledby={id} data-testid="health-cluster">
      <div className="flex items-center gap-2 px-4 pt-3 pb-1.5">
        <span id={id} data-testid="health-cluster-caption" className={LABEL}>
          {entries.length > 1
            ? t('{{count}} items · same password', { count: entries.length })
            : t('Same password as other items')}
        </span>
        <span aria-hidden className="h-px flex-1 bg-line" />
      </div>
      {entries.map(entry => (
        <Item key={entry.id} entry={entry} issues />
      ))}
    </div>
  )
}
