import type { ReactNode } from 'react'
import { useUi, setView, type View } from '@/store'
import RailButton from '@/components/elements/RailButton'

// One rail tile per `ui.view`. Every view button is the same button — which one
// is lit is the only thing that differs — so they share this instead of a file
// each. `detail` is a status the tile wears (see RailButton).
export default function ViewButton({
  view,
  label,
  detail,
  testid,
  children
}: {
  view: View
  label: string
  detail?: string
  testid: string
  children: ReactNode
}) {
  const selected = useUi(state => state.view === view)

  return (
    <RailButton
      label={label}
      detail={detail}
      selected={selected}
      onClick={() => setView(view)}
      testid={testid}
    >
      {children}
    </RailButton>
  )
}
