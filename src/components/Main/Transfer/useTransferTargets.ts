import { useMemo } from 'react'
import { useApp, selectActiveWorkspace, selectWorkspaces } from '@/store'
import { transferTargets } from '@/lib/workspace'

/**
 * The lockboxes the open one's items can be moved or copied into. Empty when
 * there are none, which is what keeps "Move to…" and "Copy to…" off the menus.
 */
export const useTransferTargets = () => {
  const list = useApp(selectWorkspaces)
  const active = useApp(selectActiveWorkspace)
  return useMemo(() => transferTargets(list, active), [list, active])
}
