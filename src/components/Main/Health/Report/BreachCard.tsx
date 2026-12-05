import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { runAudit, setBreachCheck } from '@/store'
import type { Issue } from '@/health/issues'
import type { Figure } from '@/health/score'
import Note from '@/components/elements/Note'
import BreachExplainer from '../BreachExplainer'
import { useBreachCheck } from '../useBreachCheck'
import IssueCard, { ACTION } from './IssueCard'

// Breached is the one issue behind a switch and a network lookup, so its card
// also says why the audit has no figure for it — off, under way, or failed for
// some passwords (`found` is null then: see `issueCounts`). "How we check"
// unfolds the same drawing Settings shows.
export default function BreachCard({ issue, found }: { issue: Issue; found: Figure }) {
  const { t } = useTranslation()
  const { check, unchecked } = useBreachCheck()
  const [explained, setExplained] = useState(false)
  const explainerId = useId()

  const note =
    check === 'off' ? (
      <Note testid="health-breach-off" className="mt-2">
        {t('Breach monitoring is off')}
      </Note>
    ) : check === 'checking' ? (
      <Note testid="health-breach-checking" className="mt-2">
        {t('Checking for leaks…')}
      </Note>
    ) : check === 'failed' ? (
      <Note tone="bad" testid="health-breach-unchecked" className="mt-2">
        {t('Couldn’t check {{count}} passwords. You may be offline.', { count: unchecked })}
      </Note>
    ) : null

  return (
    <IssueCard
      issue={issue}
      count={found}
      note={note}
      actions={
        <>
          {check === 'off' && (
            <button
              type="button"
              data-testid="health-breach-on"
              onClick={() => setBreachCheck(true)}
              className={ACTION}
            >
              {t('Turn on monitoring')}
            </button>
          )}
          {check === 'failed' && (
            <button
              type="button"
              data-testid="health-breach-retry"
              onClick={() => void runAudit()}
              className={ACTION}
            >
              {t('Try again')}
            </button>
          )}
          <button
            type="button"
            data-testid="health-breach-explain"
            aria-expanded={explained}
            aria-controls={explainerId}
            onClick={() => setExplained(open => !open)}
            className={ACTION}
          >
            {explained ? t('Hide details') : t('How we check')}
          </button>
        </>
      }
    >
      {explained && (
        <BreachExplainer id={explainerId} testid="health-breach-explainer" className="mt-3" />
      )}
    </IssueCard>
  )
}
