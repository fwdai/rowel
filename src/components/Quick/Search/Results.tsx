import { useTranslation } from 'react-i18next'
import type { ItemSection } from '@/services/itemResults'
import ItemRow from '@/components/elements/ItemRow'
import { LABEL } from '@/components/elements/tokens'

interface Props {
  listId: string
  sections: ItemSection[]
  /** Where the arrows are, counted across every section. */
  focused: number
  /** The rows are still being read: nothing is listed, and nothing said of it. */
  loading: boolean
  /** Whether the lockbox has anything in it, to say why nothing is listed. */
  empty: boolean
  optionId: (id: string) => string
  onRun: (index: number) => void
  onHover: (index: number) => void
}

// The items, in the runs `itemSections` puts them in, each under its name.
export default function Results({
  listId,
  sections,
  focused,
  loading,
  empty,
  optionId,
  onRun,
  onHover
}: Props) {
  const { t } = useTranslation()
  // Each section's first row, counted across all of them.
  const starts = sections.map((_, at) =>
    sections.slice(0, at).reduce((count, section) => count + section.entries.length, 0)
  )

  return (
    <div
      id={listId}
      role="listbox"
      aria-label={t('Search all items')}
      // Clicking a row must not pull focus out of the field.
      onMouseDown={e => e.preventDefault()}
      className="min-h-0 flex-1 overflow-y-auto p-2"
    >
      {sections.length === 0 && !loading && (
        <div className="px-2.5 py-10 text-center text-base text-text3" data-testid="quick-empty">
          {empty ? t('Your vault is empty') : t('No results')}
        </div>
      )}

      {sections.map((section, at) => (
        <div
          key={section.id}
          role="group"
          aria-labelledby={`quick-section-${section.id}`}
          className="mb-1 last:mb-0"
        >
          <div id={`quick-section-${section.id}`} className={`px-2.5 pb-1 pt-2 ${LABEL}`}>
            {t(section.label)}
          </div>
          {section.entries.map((entry, row) => {
            const index = starts[at] + row
            return (
              <ItemRow
                key={entry.id}
                id={optionId(entry.id)}
                entry={entry}
                focused={index === focused}
                onClick={() => onRun(index)}
                onHover={() => onHover(index)}
                testid="quick-item"
              />
            )
          })}
        </div>
      ))}
    </div>
  )
}
