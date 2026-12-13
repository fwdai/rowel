import type { Entry, EntryMeta } from '@/api/types'
import { editEntry, openSend } from '@/store'
import { isKnownKind } from '@/kinds'
import { duplicate } from '@/services/duplicate'
import Archived from './Archived'
import MoreMenu from './MoreMenu'
import PrimaryButton from './PrimaryButton'
import { useTransferActions } from '../../../Transfer/useTransferActions'

interface Props {
  entry: EntryMeta
  // The decrypted entry, or null while `revealEntry` is still in flight.
  revealed: Entry | null
  settling?: boolean
  onDelete: () => void
}

// The detail header's action cluster: an overflow menu (Edit, Share, Duplicate,
// Move to…, Copy to…, Archive) and the per-type primary copy action — or, for
// a tombstone, Restore and the last delete. The phone shell spreads the same
// two across its nav row and bottom button.
export default function Actions({ entry, revealed, settling, onDelete }: Props) {
  const transfer = useTransferActions([entry.id])

  // A tombstone is read-only, so it swaps the whole cluster rather than greying
  // parts of it out: nothing here applies to a row that is already archived.
  if (entry.deletedAt) return <Archived entry={entry} />
  // An item of a kind this build does not know has nothing to edit, share or
  // copy: archiving it is all there is.
  if (!isKnownKind(entry.type)) return <MoreMenu onDelete={onDelete} />

  return (
    <div className="flex flex-none items-center gap-1.5">
      <MoreMenu
        onDelete={onDelete}
        onEdit={() => editEntry()}
        onShare={() => openSend(entry.id)}
        onDuplicate={() => void duplicate(entry)}
        {...transfer}
      />
      <PrimaryButton type={entry.type} revealed={revealed} settling={settling} />
    </div>
  )
}
