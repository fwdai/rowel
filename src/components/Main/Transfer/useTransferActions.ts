import { openTransfer } from '@/store'
import { useTransferTargets } from './useTransferTargets'

/**
 * "Move to…" and "Copy to…" for the items `ids`, as a menu takes them — or
 * neither, when there is no lockbox they can go to.
 */
export const useTransferActions = (ids: string[]) => {
  const reachable = useTransferTargets().length > 0
  if (!reachable) return {}
  return {
    onMove: () => openTransfer('move', ids),
    onCopy: () => openTransfer('copy', ids)
  }
}
