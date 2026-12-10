import { useId, type ReactNode } from 'react'
import type { Workspace } from '@/api/types'
import Monogram from '@/components/elements/Monogram'
import { LABEL, META_TYPE } from '@/components/elements/tokens'
import { cx } from '@/utils/cx'

interface Props {
  lockbox: Workspace
  label: string
  count: number
  children: ReactNode
}

// One other lockbox's matches, under a caption like the list's kind sections:
// the lockbox's tile and name in place of the kind's, and how many matched.
export default function Section({ lockbox, label, count, children }: Props) {
  const id = useId()

  return (
    <div role="group" aria-labelledby={id} data-testid={`other-lockbox-${lockbox.id}`}>
      <div
        className={cx(
          'sticky top-0 z-10 flex h-8 w-full items-center gap-1.5 bg-list px-4 max-md:bg-screen',
          LABEL
        )}
      >
        <Monogram name={label} seed={lockbox.id} color={lockbox.color} size={16} fontSize={9} />
        <span id={id} className="truncate">
          {label}
        </span>
        <span className={`${META_TYPE} opacity-60`}>{count}</span>
      </div>
      {children}
    </div>
  )
}
