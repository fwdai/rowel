import type { KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import Kbd from '@/components/elements/Kbd'
import { SearchGlyph } from '@/components/Main/icons'

interface Props {
  value: string
  onChange: (value: string) => void
  onKeyDown: (e: KeyboardEvent<HTMLInputElement>) => void
  // The listbox this field drives, and the row currently focused in it.
  listId: string
  activeId?: string
  // A copy has landed and the window is about to go: nothing typed now may
  // land in the field (a ⌘V aimed at the app underneath).
  readOnly: boolean
}

// The quick window's one focusable control, drawn as the palette's field is:
// borderless on a hairline, between the search glyph and an `esc` hint. It is
// the combobox for whichever list is below it — the items, or one item's
// actions — so focus never leaves it.
export default function Field({ value, onChange, onKeyDown, listId, activeId, readOnly }: Props) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-none items-center gap-[11px] px-4 py-3.5 inset-shadow-hairline">
      <SearchGlyph className="flex-none text-text3" />
      <input
        // The view is mounted afresh every time the window is put up.
        autoFocus
        type="text"
        role="combobox"
        aria-expanded="true"
        aria-controls={listId}
        aria-activedescendant={activeId}
        aria-autocomplete="list"
        value={value}
        readOnly={readOnly}
        onChange={e => onChange(e.target.value)}
        onKeyDown={onKeyDown}
        placeholder={t('Search all items')}
        aria-label={t('Search all items')}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        autoComplete="off"
        data-testid="quick-search-input"
        className="min-w-0 flex-1 border-0 bg-transparent text-lg text-text caret-accent outline-none placeholder:text-text2"
      />
      <Kbd>esc</Kbd>
    </div>
  )
}
