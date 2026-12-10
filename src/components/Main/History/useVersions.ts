import { useEffect, useState } from 'react'
import { listEntryVersions, type EntryVersion } from '@/api/history'

export interface Listed {
  /** Newest first, or null until the list arrives. */
  versions: EntryVersion[] | null
  failed: boolean
}

/**
 * An item's past versions, as its history lists them: when each was replaced,
 * nothing it held. Read again when the item's `updatedAt` moves, which is what
 * a sync merge that replaced it here, and so added a version, does.
 */
export function useVersions(entryId: string, stamp?: string): Listed {
  const [listed, setListed] = useState<Listed>({ versions: null, failed: false })

  useEffect(() => {
    let active = true
    listEntryVersions(entryId)
      .then(versions => active && setListed({ versions, failed: false }))
      .catch(() => active && setListed({ versions: null, failed: true }))
    return () => {
      active = false
    }
  }, [entryId, stamp])

  return listed
}
