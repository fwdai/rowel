import { cx } from '@/utils/cx'
import ListColumn from '../../Body/ListColumn'
import Filter from '../../Health/List/Filter'
import { useListTitle } from '../../Body/ListColumn/useListTitle'
import BackButton from '../BackButton'
import NavBar from '../NavBar'
import { PUSHED_SCREEN, SCREEN_SCROLLER, TAB_BAR_CLEARANCE } from '../chrome'
import { useSwipeBack } from '../useSwipeBack'

/**
 * What the report found, pushed over it: the nav row back to the report, with
 * the Health filter at its far end, so the list can be narrowed again without
 * going back; then the list column the desktop draws — each item once with
 * every issue it has, the reused ones in their clusters, or the column's own
 * word for an empty filter. No title row: the back control says where this
 * is, and the filter what it shows.
 *
 * One level deep, as a settings pane is: the tab bar stays up over it, so the
 * scroller keeps its clearance, and an edge swipe is the back control by
 * gesture.
 */
export default function List({ onBack }: { onBack: () => void }) {
  const title = useListTitle()
  const swipe = useSwipeBack(onBack)

  return (
    <div {...swipe.screen} data-testid="health-list-screen" className={PUSHED_SCREEN}>
      <NavBar
        leading={<BackButton testid="health-back" label={title} onClick={onBack} />}
        trailing={<Filter />}
      />
      <ListColumn heading={null} scroller={cx(SCREEN_SCROLLER, TAB_BAR_CLEARANCE)} />
      <div {...swipe.edge} />
    </div>
  )
}
