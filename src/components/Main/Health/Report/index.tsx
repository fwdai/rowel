import { useVault } from '@/store'
import { ISSUES } from '@/health/issues'
import { issueCounts } from '@/health/score'
import { cx } from '@/utils/cx'
import { CARD } from '@/components/elements/tokens'
import Header from './Header'
import ScoreCard from './ScoreCard'
import IssueCard from './IssueCard'
import BreachCard from './BreachCard'

// The Health view's detail pane while no item is open: how the lockbox stands,
// and one row for each thing the audit looks for, in ISSUES order, found or
// not. One readable column rather than the pane's full width. While the
// audit is out the same report stands with no answers in it, so nothing moves
// when they land. The phone's list root carries it under its rows.
export default function Report() {
  const audit = useVault(state => state.audit)
  const counts = audit && issueCounts(audit)

  return (
    <div
      data-testid="health-report"
      aria-busy={!audit || undefined}
      className="mx-auto w-full max-w-[560px]"
    >
      <Header />
      <ScoreCard audit={audit} />
      <div data-testid="health-issues" className={cx(CARD, 'mt-6')}>
        {ISSUES.map(issue => {
          const count = counts && counts[issue.kind]
          return issue.kind === 'breached' ? (
            <BreachCard key={issue.kind} issue={issue} found={count} />
          ) : (
            <IssueCard key={issue.kind} issue={issue} count={count} />
          )
        })}
      </div>
    </div>
  )
}
