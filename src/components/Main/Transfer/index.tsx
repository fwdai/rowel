import { useUi } from '@/store'
import TransferDialog from './TransferDialog'

/**
 * The picker of where items go, for "Move to…" and "Copy to…". Mounted once,
 * here in the shell's overlays, so an entry's menu and the batch bar raise the
 * same dialog (`openTransfer`). A lock drops it with the rest of the session's
 * surfaces.
 */
export default function Transfer() {
  const transfer = useUi(state => state.transfer)
  return transfer ? <TransferDialog mode={transfer.mode} ids={transfer.ids} /> : null
}
