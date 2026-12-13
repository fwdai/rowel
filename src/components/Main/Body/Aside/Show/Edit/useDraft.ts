import { useState, useEffect, useMemo } from 'react'
import {
  useVault,
  setCurrentEntry,
  setNoEntry,
  saveEntry,
  setDraftPending,
  clearPrefill,
  isModalOpen
} from '@/store'
import { useBack } from '@/hooks/useBack'
import { kindOf } from '@/kinds'
import { pruneExtra, pruneWebsites } from '@/components/elements/fields'
import { mergeFields } from '@/components/Main/Scan/fields'
import type { DraftValue, EntryDraft } from '@/kinds/draft'
import type { Entry, EntryType } from '@/api/types'
import { t } from '@/i18n'

export interface Draft {
  model: EntryDraft
  /** Writes one draft key; the list shapes are the whole-collection blocks. */
  set: (name: string, value: DraftValue) => void
  /** Something has been typed since the draft was loaded. */
  dirty: boolean
  /** Save has been attempted, so required fields may now complain. */
  attempted: boolean
  /** Cancel is armed: the next request discards. */
  confirmDiscard: boolean
  /** A save is out with the backend; further requests are ignored until it lands. */
  saving: boolean
  saveError: string | null
  save: () => void
  cancel: () => void
}

/**
 * One editing session: the draft, its dirty baseline, the two-press discard
 * guard, and the ⌘⏎ / Esc bindings. Mounted only while editing and keyed on the
 * entry, so every session starts from a fresh read of the vault.
 */
export function useDraft(type: EntryType, revealed: Entry | null): Draft {
  const kind = kindOf(type)
  // `Show` holds the editor back until an existing entry's reveal has landed,
  // so the decrypted values are already here at mount. Seeding from them beats
  // adopting them in an effect, which raced whatever was typed first — and
  // means a later reveal (a sync merge moving `updatedAt`) cannot replace the
  // draft. The baseline is the state at open; a concurrent change resolves
  // through last-writer-wins on save.
  // Fields a scan read out of an image, waiting for a form to land in. A new
  // entry's are in the store before this mounts, so they are part of the
  // initial draft — the editor opens already filled in, and nothing about it
  // reads as unsaved typing.
  const [seed] = useState(() => useVault.getState().prefill)
  // A new draft is cut to the picker's answer by its kind (a template's rows
  // laid out); an entry already saved keeps the rows it has.
  const fill = (draft: EntryDraft, fields: Record<string, string>): EntryDraft => {
    const merged = mergeFields(draft, fields)
    return !merged.id && kind.seeded ? kind.seeded(merged) : merged
  }
  const initial = (): EntryDraft => fill({ ...(revealed ?? kind.defaults) }, seed ?? {})

  const [attempted, setAttempted] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [confirmDiscard, setConfirmDiscard] = useState(false)
  const [saving, setSaving] = useState(false)
  const [saveAsked, setSaveAsked] = useState(false)
  const [model, setModel] = useState<EntryDraft>(initial)
  // What the model looked like when it was loaded — the dirty baseline.
  const [pristine] = useState<EntryDraft>(initial)

  // Compared serialized, once per edit rather than once per render: the draft
  // re-renders on every keystroke and the baseline never changes.
  const pristineJson = useMemo(() => JSON.stringify(pristine), [pristine])
  const dirty = useMemo(() => JSON.stringify(model) !== pristineJson, [model, pristineJson])

  // Said to the store while this session lasts, for a jump from outside the
  // editor to ask before it takes the editor away (`openItem`): unsaved
  // changes, and a save that has not landed yet — asked for or out with the
  // backend — since it selects its row when it does, changed or not.
  useEffect(() => {
    setDraftPending(dirty || saveAsked || saving)
    return () => setDraftPending(false)
  }, [dirty, saveAsked, saving])

  const set = (name: string, value: DraftValue) => {
    setConfirmDiscard(false)
    setModel(current => ({ ...current, [name]: value }))
  }

  // A scan of what is already being edited arrives after the mount: it fills
  // this draft's blanks in place rather than opening a second one. Consumed
  // either way, so the prefill can never seed a later entry.
  const prefill = useVault(state => state.prefill)
  useEffect(() => {
    if (!prefill) return
    if (prefill !== seed) setModel(current => fill(current, prefill))
    clearPrefill()
    // `fill` reads only the kind, which this session never changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [prefill, seed])

  const close = () => {
    if (model.id) setCurrentEntry(model.id)
    else setNoEntry()
  }

  // Esc / Cancel. Unsaved edits arm an inline confirm on the Cancel button
  // instead of a blocking dialog; the next request discards.
  const cancel = () => {
    if (!dirty || confirmDiscard) {
      close()
      return
    }
    setConfirmDiscard(true)
  }

  // A box brings what was typed to its stored form as the caret leaves it: a
  // date to ISO, a URL its scheme, whatever a field's own leaving does. ⌘⏎
  // saves with the caret still in the box, so a save first takes the caret
  // out, and the write waits for the render that carries what leaving wrote
  // (`write`, below). However the save was asked for, what is stored is what
  // leaving the box would have stored.
  //
  // One write at a time. A new entry has no id until the backend answers, so a
  // second press while the first is in flight minted a second id — and a second
  // row — for the same draft.
  const save = () => {
    if (saving) return
    const focused = document.activeElement
    if (focused instanceof HTMLElement) focused.blur()
    setSaveAsked(true)
  }

  const write = () => {
    if (!kind.isValid(model)) {
      setAttempted(true)
      return
    }
    setSaveError(null)
    setSaving(true)
    // The rotation stamp and the password history are the core's to write: it
    // compares the saved password with the stored one, so a password typed
    // back to what it was is no change (see `Entry::record_password_change`).
    // Never imply success on a failed write: surface the error, stay in edit.
    saveEntry(pruneWebsites(pruneExtra(model)))
      .catch(() => setSaveError(t('Could not save. Please try again.')))
      .finally(() => setSaving(false))
  }

  useEffect(() => {
    if (!saveAsked) return
    setSaveAsked(false)
    write()
    // Run by the ask alone, with the draft of the render the ask landed in.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [saveAsked])

  // Bound fresh every render: both handlers close over the current draft.
  //
  // Both keys stand down while a dialog is up. The editor opens dialogs of its
  // own (the generator, off the password row), and this listener is on
  // `document` — so it sees Escape on the way *down* to the dialog's own
  // handler. Without the guard, dismissing the generator would also end the
  // edit session, and ⌘⏎ inside it would save the draft behind it.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (isModalOpen()) return
      if (event.key === 'Escape') return cancel()
      if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) {
        event.preventDefault()
        save()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  })
  // Android's Back is the same guarded Cancel: the first press arms it, the
  // second discards. A dialog over the editor is over it there too.
  useBack(cancel)

  return { model, set, dirty, attempted, confirmDiscard, saving, saveError, save, cancel }
}
