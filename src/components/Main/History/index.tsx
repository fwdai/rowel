import { useUi } from '@/store'
import HistoryDialog from './HistoryDialog'

/**
 * The gate, as the send dialog's is: an item's history exists only while the
 * store names the item, so the version opened, what it held and anything that
 * went wrong are dropped with it, and another item's history is another
 * dialog. Mounted once from Main, under whichever frame the shell hands down.
 */
export default function History() {
  const entryId = useUi(state => state.historyFor)

  return entryId ? <HistoryDialog key={entryId} entryId={entryId} /> : null
}
