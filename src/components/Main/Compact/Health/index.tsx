import { useState } from 'react'
import { setHealthFilter, useVault } from '@/store'
import type { HealthFilter } from '@/health/rows'
import { useBack } from '@/hooks/useBack'
import { ReviewProvider } from '../../Health/review'
import Stack from '../Stack'
import Root from './Root'
import List from './List'

/**
 * Health on the phone: a status page that drills in. The report is the root,
 * and the list of what it found is a screen pushed over it — where the
 * desktop sets the two side by side.
 *
 * Whether the list is up is local state, as a settings pane is (see
 * `Compact/Settings`): it is the phone's structure, not anything the store
 * says, and it belongs to this screen — it starts at the report, and leaving
 * Health by any tab unmounts it, so coming back is the report again.
 *
 * The report's ways in (an issue's card, its next step, All issues) narrow
 * the list through `setHealthFilter` on either shell. Here they push it too,
 * through the `ReviewProvider` the report's parts read — the way a section
 * body moves the phone's Settings through `SectionNavProvider` — so the
 * report itself never asks which shell it is in.
 *
 * An item open in Health is one of the list's rows, so the list is what lies
 * under it. When something opens one with the report up — the banner's link
 * to a reused password landing here from another view (`openReused`), a row
 * saved new from the empty report — the list goes under it in the same
 * render, and Back from the item is Back to the list, as everywhere else.
 *
 * Android's Back steps off the list here, where that state is held; an item
 * over the list offers its own way back, and arrived after it.
 */
export default function Health() {
  const [list, setList] = useState(false)
  const open = useVault(state => state.currentId !== null)
  if (open && !list) setList(true)

  const review = (filter: HealthFilter) => {
    setHealthFilter(filter)
    setList(true)
  }
  const back = () => setList(false)
  useBack(back, list)

  return (
    <ReviewProvider value={review}>
      <Stack under={<Root />} over={list && <List onBack={back} />} />
    </ReviewProvider>
  )
}
