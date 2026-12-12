import type { ReactNode } from 'react'
import { useVault } from '@/store'
import { ISSUES } from '@/health/issues'
import { issueCounts } from '@/health/score'
import { isMobile } from '@/lib/platform'
import { cx } from '@/utils/cx'
import { CARD } from '@/components/elements/tokens'
import Header from './Header'
import ScoreCard from './ScoreCard'
import IssueCard from './IssueCard'
import BreachCard from './BreachCard'
import RecoveryKitCard from './RecoveryKitCard'
import PlaintextCard from './PlaintextCard'

interface Props {
  /**
   * What stands over the score card: the heading row by default. The phone's
   * Health root has its title and the way to check again in its own header
   * row, so it sends the stamp alone.
   */
  header?: ReactNode
  /** Rows ahead of the issues, in their card: the phone's way into all of them. */
  children?: ReactNode
}

// How the lockbox stands, and one row for each thing the audit looks for, in
// ISSUES order, found or not. One readable column rather than the pane's full
// width. Until the first audit lands the same report stands with no answers in
// it, so nothing moves when they do. The desktop's detail pane while no item is
// open, and the phone's Health root (`Compact/Health`).
export default function Report({ header = <Header />, children }: Props) {
  const audit = useVault(state => state.audit)
  const busy = useVault(state => !state.audit && state.auditing)
  const counts = audit && issueCounts(audit)

  return (
    <div
      data-testid="health-report"
      aria-busy={busy || undefined}
      className="mx-auto w-full max-w-[560px]"
    >
      {header}
      <ScoreCard />
      <RecoveryKitCard />
      {!isMobile && <PlaintextCard />}
      <div data-testid="health-issues" className={cx(CARD, 'mt-6 max-md:mt-5')}>
        {children}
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
