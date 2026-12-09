import { useEffect, useState } from 'react'
import type { Entry } from '@/api/types'
import { revealEntryVersion } from '@/api/history'
import { completeEntry } from '@/kinds'

export interface Opened {
  /** The version unsealed, or null until it arrives. */
  entry: Entry | null
  failed: boolean
}

/**
 * One past version, unsealed in Rust only now that it is opened, and held for
 * as long as the page showing it is mounted: back to the list, the dialog
 * closed or the vault locked, it is dropped with the component.
 */
export function useVersion(entryId: string, version: number): Opened {
  const [opened, setOpened] = useState<Opened>({ entry: null, failed: false })

  useEffect(() => {
    let active = true
    revealEntryVersion(entryId, version)
      .then(entry => active && setOpened({ entry: completeEntry(entry), failed: false }))
      .catch(() => active && setOpened({ entry: null, failed: true }))
    return () => {
      active = false
    }
  }, [entryId, version])

  return opened
}
