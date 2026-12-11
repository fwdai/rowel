import { useTranslation } from 'react-i18next'
import type { EntryMeta } from '@/api/types'
import ResultRow from '@/components/elements/ResultRow'
import { ItemContent } from '@/components/elements/ItemRow'
import { ArrowRightGlyph, CopyGlyph, ExternalGlyph } from '@/components/Main/icons'
import type { QuickAction } from './actions'

interface Props {
  listId: string
  entry: EntryMeta
  actions: QuickAction[]
  focused: number
  optionId: (id: string) => string
  onRun: (index: number) => void
  onHover: (index: number) => void
}

const GLYPHS = { copy: CopyGlyph, website: ExternalGlyph, open: ArrowRightGlyph }

// One item's actions, in place of the items: the item as its row drew it, and
// under it what its kind can do, as the palette draws its commands.
export default function ActionList({
  listId,
  entry,
  actions,
  focused,
  optionId,
  onRun,
  onHover
}: Props) {
  const { t } = useTranslation()

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* In line with the rows below it: the list's padding, the row's and its border. */}
      <div className="flex flex-none items-center gap-3 px-[19px] py-2.5 inset-shadow-hairline">
        <ItemContent entry={entry} />
      </div>
      <div
        id={listId}
        role="listbox"
        aria-label={entry.title}
        onMouseDown={e => e.preventDefault()}
        className="min-h-0 flex-1 overflow-y-auto p-2"
        data-testid="quick-actions"
      >
        {actions.map((action, index) => {
          const Glyph = GLYPHS[action.type]
          return (
            <ResultRow
              key={action.id}
              id={optionId(action.id)}
              focused={index === focused}
              onClick={() => onRun(index)}
              onHover={() => onHover(index)}
              testid="quick-action"
              className="rounded-sm px-2.5 py-[9px]"
            >
              <span className="grid w-5 flex-none place-items-center text-text3">
                <Glyph size={14} />
              </span>
              <span className="min-w-0 flex-1 truncate text-base text-text2">{t(action.label)}</span>
            </ResultRow>
          )
        })}
      </div>
    </div>
  )
}
