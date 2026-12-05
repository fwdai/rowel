import { useTranslation } from 'react-i18next'
import { explained } from '@/health/issues'
import { useDisclosure } from '@/hooks/useDisclosure'
import BreachExplainer from '@/components/Main/Health/BreachExplainer'
import { ACTION } from '@/components/Main/Health/Report/IssueCard'
import type { DetailProps } from './types'

// How often this password turned up in leaks, and "How we check" unfolding the
// drawing the report and Settings show. A breach always comes with its count;
// the issue's general words stand in should one ever arrive without.
export default function Breached({ issue, item }: DetailProps) {
  const { t } = useTranslation()
  const explainer = useDisclosure()
  const count = item.breachCount

  return (
    <>
      <p>
        {count && issue.itemText ? t(issue.itemText, { count }) : explained(t, issue)}{' '}
        <button
          type="button"
          data-testid="entry-issue-explain"
          {...explainer.toggle}
          className={ACTION}
        >
          {explainer.open ? t('Hide details') : t('How we check')}
        </button>
      </p>
      {explainer.open && (
        <BreachExplainer id={explainer.id} testid="entry-issue-explainer" className="mt-2.5" />
      )}
    </>
  )
}
