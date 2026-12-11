import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import type { EntryMeta } from '@/api/types'
import { quickHide } from '@/api/quick'
import { useActivityPing } from '@/hooks/useActivityPing'
import { searchIndex } from '@/services/entries'
import { itemSections } from '@/services/itemResults'
import Footer, { type Hint } from '../Footer'
import Field from './Field'
import Results from './Results'
import ActionList from './ActionList'
import { actionsFor, primaryAction, runAction, type QuickAction } from './actions'
import { intentOf, step } from './keys'

const LIST_ID = 'quick-listbox'
const itemId = (id: string) => `quick-item-${id}`
const actionId = (id: string) => `quick-action-${id}`

// How long "Copied" stays up before the window goes: long enough to be read,
// short enough that the paste it was for is not kept waiting.
const CONFIRM_MS = 400
// How long "Nothing to copy" stays up; the window stays, for another choice.
const EMPTY_MS = 1800

/** The item whose actions are up, and which of them the arrows are on. */
interface Open {
  entry: EntryMeta
  at: number
}

type Note = 'copied' | 'empty'

/**
 * The unlocked quick window: one field over the open lockbox's items, and the
 * focused item's actions on → or Tab. Mounted afresh each time the window is
 * put up, so it always starts on an empty search. While the rows of this
 * showing are still being read (`loading`) it has none: the field takes what
 * is typed, and there is nothing yet for Enter to act on.
 */
export default function Search({ entries, loading }: { entries: EntryMeta[]; loading?: boolean }) {
  const { t } = useTranslation()
  const [query, setQuery] = useState('')
  const [focus, setFocus] = useState(0)
  const [open, setOpen] = useState<Open | null>(null)
  const [note, setNote] = useState<Note | null>(null)
  // An action is under way or has landed: further keys wait for it.
  const [busy, setBusy] = useState(false)
  const timer = useRef(0)
  useActivityPing()
  useEffect(() => () => clearTimeout(timer.current), [])

  const index = useMemo(() => searchIndex(entries), [entries])
  const sections = itemSections(entries, query, { index })
  const items = sections.flatMap(section => section.entries)
  // Results shrink as the query narrows; clamp rather than reset so the focus
  // survives a backspace.
  const focused = Math.min(focus, Math.max(items.length - 1, 0))
  const item = items[focused]
  const actions = open ? actionsFor(open.entry) : []
  const actionAt = open ? Math.min(open.at, actions.length - 1) : 0
  const action = open ? actions[actionAt] : undefined

  const perform = (entry: EntryMeta, chosen: QuickAction) => {
    if (busy) return
    setBusy(true)
    clearTimeout(timer.current)
    void runAction(entry, chosen).then(outcome => {
      if (outcome === 'copied') {
        setNote('copied')
        timer.current = window.setTimeout(() => void quickHide().catch(() => {}), CONFIRM_MS)
      } else if (outcome === 'empty') {
        setBusy(false)
        setNote('empty')
        timer.current = window.setTimeout(() => setNote(null), EMPTY_MS)
      } else if (chosen.type === 'website') {
        void quickHide().catch(() => {})
      }
      // "Open in Rowel" took the window down itself.
    })
  }

  const run = (at: number) => {
    if (open) {
      const chosen = actions[at]
      if (chosen) perform(open.entry, chosen)
    } else if (items[at]) {
      perform(items[at], primaryAction(items[at]))
    }
  }

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    // A key that finishes an IME composition is the composition's.
    if (e.nativeEvent.isComposing) return
    const input = e.currentTarget
    const intent = intentOf(e.key, {
      actions: !!open,
      caretAtEnd: input.selectionStart === input.value.length,
      shift: e.shiftKey
    })
    if (!intent) return
    e.preventDefault()
    if (busy) return
    switch (intent.type) {
      case 'move':
        if (open) setOpen({ ...open, at: step(actionAt, intent.step, actions.length) })
        else setFocus(step(focused, intent.step, items.length))
        break
      case 'run':
        run(open ? actionAt : focused)
        break
      case 'open':
        if (item) setOpen({ entry: item, at: 0 })
        break
      case 'back':
        setOpen(null)
        break
    }
  }

  const type = (value: string) => {
    setQuery(value)
    setOpen(null)
    setFocus(0)
  }

  const hints: Hint[] = open
    ? [
        ...(action ? [{ keys: '↵', label: t(action.label) }] : []),
        { keys: '←', label: t('Back') }
      ]
    : [
        ...(item ? [{ keys: '↵', label: t(primaryAction(item).label) }] : []),
        ...(item ? [{ keys: '→', label: t('More actions') }] : []),
        { keys: 'esc', label: t('Close') }
      ]

  return (
    <>
      <Field
        value={query}
        onChange={type}
        onKeyDown={onKeyDown}
        listId={LIST_ID}
        activeId={open ? action && actionId(action.id) : item && itemId(item.id)}
        readOnly={busy}
      />
      {open ? (
        <ActionList
          listId={LIST_ID}
          entry={open.entry}
          actions={actions}
          focused={actionAt}
          optionId={actionId}
          onRun={run}
          onHover={at => setOpen({ ...open, at })}
        />
      ) : (
        <Results
          listId={LIST_ID}
          sections={sections}
          focused={focused}
          loading={!!loading}
          empty={entries.length === 0}
          optionId={itemId}
          onRun={run}
          onHover={setFocus}
        />
      )}
      <Footer
        hints={hints}
        note={
          note === 'copied'
            ? { text: t('Copied'), tone: 'good' }
            : note === 'empty'
              ? { text: t('Nothing to copy'), tone: 'muted' }
              : null
        }
      />
    </>
  )
}
