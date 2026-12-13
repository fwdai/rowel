import { useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { closePalette, openItem, showNotice } from '@/store'
import { useBack } from '@/hooks/useBack'
import { useDialogPresence } from '@/hooks/useDialogPresence'
import { LABEL } from '@/components/elements/tokens'
import Input from './Input'
import CommandRow from './CommandRow'
import ItemRow from './ItemRow'
import { useResults } from './useResults'

// Only one palette is ever mounted, so a constant is id enough. The rows need
// ids of their own for `aria-activedescendant`: the focused row is never the
// focused element, so nothing else tells a reader which one it is.
const LIST_ID = 'palette-listbox'
const ITEMS_ID = 'palette-items'
const optionId = (id: string) => `palette-option-${id}`
const itemId = (id: string) => `palette-item-${id}`

// The palette itself. Mounted only while open, so the query, the focused row,
// and the input focus all reset on every ⌘K.
export default function Panel() {
  const { t } = useTranslation()
  const [query, setQuery] = useState('')
  const [focus, setFocus] = useState(0)
  // The palette keeps its own keyboard handling rather than the shared focus
  // hook, so it says for itself that it is a modal surface — and what Android's
  // Back does to one.
  useDialogPresence()
  useBack(closePalette, true, 'overlay')

  const { commands, items } = useResults(query)
  // One run of rows for the arrows: the commands, then the items below them.
  const count = commands.length + items.length

  // Results shrink as the query narrows; clamp rather than reset so the focus
  // survives a backspace.
  const focused = Math.min(focus, Math.max(count - 1, 0))
  const focusedItem = items[focused - commands.length]
  const focusedId = commands[focused]
    ? optionId(commands[focused].id)
    : focusedItem && itemId(focusedItem.id)

  const move = (step: number) => setFocus(count === 0 ? 0 : (focused + step + count) % count)

  // An item is opened unless the editor behind the palette holds unsaved
  // changes or a save still out (`openItem`): the editor stays, and the
  // notice says what to do.
  const open = (id: string) => {
    if (!openItem(id)) showNotice(t('Save or discard your changes before opening another item.'))
  }

  const run = (index: number) => {
    const command = commands[index]
    const item = items[index - commands.length]
    if (command) command.run()
    else if (item) open(item.id)
    else return
    closePalette()
  }

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    switch (e.key) {
      case 'Escape':
        closePalette()
        break
      case 'ArrowDown':
        move(1)
        break
      case 'ArrowUp':
        move(-1)
        break
      case 'Enter':
        run(focused)
        break
      // Focus stays in the field: there is nothing else to tab to.
      case 'Tab':
        break
      default:
        return
    }
    e.preventDefault()
  }

  return (
    <div
      onClick={closePalette}
      className="fixed inset-0 z-50 flex items-start justify-center bg-scrim px-safe pt-[92px] backdrop-blur-xs animate-fade"
    >
      <div
        data-testid="command-palette"
        role="dialog"
        aria-modal="true"
        aria-label={t('Search commands and items')}
        onClick={e => e.stopPropagation()}
        className="w-dialog overflow-hidden rounded-xl border border-line2 bg-detail shadow-float animate-pop"
      >
        <Input
          value={query}
          onChange={setQuery}
          onKeyDown={onKeyDown}
          listId={LIST_ID}
          activeId={focusedId}
        />

        <div
          id={LIST_ID}
          role="listbox"
          // Clicking a row must not pull focus out of the input.
          onMouseDown={e => e.preventDefault()}
          className="max-h-[52vh] overflow-y-auto p-2"
        >
          {count === 0 && (
            <div className="px-2.5 py-6 text-center text-base text-text3">{t('No results')}</div>
          )}

          {commands.map((command, index) => (
            <CommandRow
              key={command.id}
              id={optionId(command.id)}
              command={command}
              focused={index === focused}
              onRun={() => run(index)}
              onHover={() => setFocus(index)}
            />
          ))}

          {items.length > 0 && (
            <div role="group" aria-labelledby={ITEMS_ID} className="mt-1.5">
              <div id={ITEMS_ID} className={`px-2.5 pb-1 pt-2 ${LABEL}`}>
                {t('Items')}
              </div>
              {items.map((entry, index) => {
                const at = commands.length + index
                return (
                  <ItemRow
                    key={entry.id}
                    id={itemId(entry.id)}
                    entry={entry}
                    focused={at === focused}
                    onOpen={() => run(at)}
                    onHover={() => setFocus(at)}
                  />
                )
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
