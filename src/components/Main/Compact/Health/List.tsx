import { useTranslation } from 'react-i18next'
import { cx } from '@/utils/cx'
import ListColumn from '../../Body/ListColumn'
import Title from '../../Body/ListColumn/Title'
import BackButton from '../BackButton'
import NavBar from '../NavBar'
import {
  PUSHED_SCREEN,
  ROOT_HEADER,
  SCREEN_SCROLLER,
  SEARCH_FIELD,
  TAB_BAR_CLEARANCE
} from '../chrome'
import { useSwipeBack } from '../useSwipeBack'

/**
 * What the report found, pushed over it: the nav row back to Health, then the
 * list column the desktop draws, headed as the list root is — its title,
 * which is also the menu that narrows it by issue as the root's narrows All
 * Items by kind, so the list can be narrowed again without going back, and
 * the search field; and under them each item
 * once with every issue it has, the reused ones in their clusters, or the
 * column's own word for an empty filter.
 *
 * One level deep, as a settings pane is: the tab bar stays up over it, so the
 * scroller keeps its clearance, and an edge swipe is the back control by
 * gesture.
 */
export default function List({ onBack }: { onBack: () => void }) {
  const { t } = useTranslation()
  const swipe = useSwipeBack(onBack)

  return (
    <div {...swipe.screen} data-testid="health-list-screen" className={PUSHED_SCREEN}>
      <NavBar leading={<BackButton testid="health-back" label={t('Health')} onClick={onBack} />} />
      <ListColumn
        heading={<Title className="text-2xl" />}
        header={ROOT_HEADER}
        search={SEARCH_FIELD}
        scroller={cx(SCREEN_SCROLLER, TAB_BAR_CLEARANCE)}
      />
      <div {...swipe.edge} />
    </div>
  )
}
