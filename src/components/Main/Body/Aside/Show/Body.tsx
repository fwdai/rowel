import type { ComponentType } from 'react'
import { editEntry, saveTags } from '@/store'
import type { Entry, EntryMeta } from '@/api/types'
import { FieldsProvider } from '@/components/elements/fields'
import { isKnownKind, kindOf } from '@/kinds'
import Attachments from './Attachments'
import { takesAttachments } from './Attachments/drop'
import DeleteError from './DeleteError'
import DefaultFooter, { type FooterProps } from './Footer'
import Issues from './Issues'
import UpdateToOpen from './UpdateToOpen'

interface Props {
  entry: EntryMeta
  /** The decrypted entry, or null while `revealEntry` is still in flight. */
  revealed: Entry | null
  /** What the last delete had to say, from `useDelete`. */
  error: string | null
  /**
   * What draws the entry's tags and dates under the rows. The desktop's strip
   * by default; the phone hands in its own (`Compact/Detail/Meta`), which lays
   * the same facts out as sections and a meta line. The facts are read here
   * either way, so the two can never disagree about what the entry is filed
   * under or when it was touched.
   */
  Footer?: ComponentType<FooterProps>
}

// Everything under the identity header while reading: what the audit found
// wrong with the password, the kind's own field set in its read face (or, for
// a kind this build does not know, that an update opens it), the entry's
// attached files, the footer, and whatever the last delete had to say.
// The mirror of `Edit/Body` — a shell chooses what the header above it looks
// like, where the whole thing scrolls, and how the footer's facts are laid
// out, and adds nothing of its own.
export default function Body({ entry, revealed, error, Footer = DefaultFooter }: Props) {
  // A kind this build does not know has no field set to read the item in.
  const kind = isKnownKind(entry.type) ? kindOf(entry.type) : null

  return (
    <>
      {/* Keyed: "How we check" left open on one item is not open on the next. */}
      <Issues key={entry.id} entry={entry} revealed={revealed} />

      {!kind && <UpdateToOpen />}
      {kind && revealed && (
        <div className="mt-5">
          {/* No writer: every field in the set renders its read face. */}
          <FieldsProvider value={{ entry: { ...revealed }, set: null, attempted: false }}>
            <kind.Fields />
          </FieldsProvider>
          {/* Keyed: each entry's files are its own, read when it opens. */}
          {!entry.deletedAt && takesAttachments(entry.type) && (
            <Attachments key={entry.id} entry={entry} />
          )}
        </div>
      )}

      {/* Tags are metadata, so the footer needs no reveal to render — only to
          write: a save sends the whole entry back, secrets included. */}
      <Footer
        tags={entry.tags}
        onAdd={entry.deletedAt || !kind ? undefined : () => editEntry()}
        onSave={revealed && !entry.deletedAt ? next => saveTags(revealed, next) : undefined}
        subject={entry.title}
        createdAt={entry.createdAt}
        updatedAt={entry.updatedAt}
        deletedAt={entry.deletedAt}
      />

      <DeleteError error={error} />
    </>
  )
}
