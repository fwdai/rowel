import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { runAudit, setBreachCheck } from '@/store'
import type { Issue } from '@/health/issues'
import Note from '@/components/elements/Note'
import BreachExplainer from '../BreachExplainer'
import { useBreachCheck } from '../useBreachCheck'
import IssueCard, { ACTION } from './IssueCard'

// Breached is the one issue behind a switch and a network lookup, so its card
// also says how far the check got — off, under way, or failed for some
// passwords — and never shows "None found" for a lockbox it could not look
// up. "How we check" unfolds the same drawing Settings shows.
export default function BreachCard({ issue, found }: { issue: Issue; found: number | null }) {
  const { t } = useTranslation()
  const { check, unchecked } = useBreachCheck()
  const [explained, setExplained] = useState(false)
  const explainerId = useId()

  // `found` is already null where the lookups gave no figure (`breachedFigure`);
  // while monitoring is off there is nothing to report either way.
  const count = check === 'off' ? null : found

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
      count={count}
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
