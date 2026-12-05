import { cx } from '@/utils/cx'
import { EDGE_GUTTER } from '@/components/elements/tokens'
import { DetailEmpty } from '../../Body/Empty'
import { useVariant } from '../../Body/Empty/variant'
import { useListTitle } from '../../Body/ListColumn/useListTitle'
import Report from '../../Health/Report'
import Checked from '../../Health/Report/Checked'
import CheckAgain from '../../Health/Report/CheckAgain'
import { HEADER_ACTION, ROOT_HEADER, TAB_BAR_CLEARANCE } from '../chrome'
import Heading from '../Heading'
import AllIssues from './AllIssues'

/**
 * Health's root: the report, which is what the screen is for; what it found
 * is a list pushed over it (`List`).
 *
 * The desktop's report — the score card, then a card per issue with its
 * explanation — under a root's own header: the view's title, with Check again
 * as the corner's header action (the generator's regenerate, the settings'
 * sync chip), and how fresh the report is on the line under it, where the
 * desktop sets both beside the report's heading. The issues' card opens on
 * All issues, the way into the whole list, since here the list is not on
 * screen to be read at a glance.
 *
 * With no password to score the report has nothing to say, and the screen is
 * the same hero the desktop's detail pane shows (`Body/Aside` makes the same
 * call).
 */
export default function Root() {
  const title = useListTitle()
  const variant = useVariant()

  return (
    <div data-testid="health-screen" className="flex min-h-0 flex-1 flex-col bg-screen pt-(--safe-top)">
      <div className={`${ROOT_HEADER} px-4`}>
        <Heading title={title} />
        {!variant && <CheckAgain className={HEADER_ACTION} />}
      </div>

      <div className={cx('min-h-0 flex-1 overflow-y-auto px-4', TAB_BAR_CLEARANCE)}>
        {variant ? (
          <DetailEmpty variant={variant} />
        ) : (
          <Report header={<Checked className={cx('block', EDGE_GUTTER)} />}>
            <AllIssues />
          </Report>
        )}
      </div>
    </div>
  )
}
