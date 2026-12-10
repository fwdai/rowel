import { useTranslation } from 'react-i18next'
import { useUi, useVault, runAudit, setBreachCheck } from '@/store'
import EmptyState from '@/components/elements/EmptyState'
import { SearchEmpty } from '../../Body/Empty/variants'
import Item from '../../Body/List/Item'
import { CheckGlyph, RefreshGlyph, ShieldGlyph } from '../../icons'
import { useBreachCheck } from '../useBreachCheck'
import { useHealthRows } from './useHealthRows'
import Cluster from './Cluster'
import Files from './Files'

// What the column says when the filter leaves no rows: one line, as every
// list column's empty state is, and never a hero — the report beside it is
// the page.
function Nothing() {
  const { t } = useTranslation()
  const filter = useUi(state => state.healthFilter)
  const { check, unchecked } = useBreachCheck()
  const breached = filter === 'breached'

  if (breached && check === 'off')
    return (
      <EmptyState
        compact
        testid="health-list-breach-off"
        mark={<ShieldGlyph size={16} />}
        title={t('Breach monitoring is off')}
        primary={{
          label: t('Turn on monitoring'),
          onClick: () => setBreachCheck(true),
          testid: 'health-list-breach-on'
        }}
      />
    )
  if (breached && check === 'checking')
    return (
      <EmptyState
        compact
        testid="health-list-checking"
        mark={<RefreshGlyph size={16} />}
        title={t('Checking for leaks…')}
      />
    )
  if (breached && check === 'failed')
    return (
      <EmptyState
        compact
        testid="health-list-unchecked"
        mark={<ShieldGlyph size={16} />}
        title={t('Couldn’t check {{count}} passwords', { count: unchecked })}
        primary={{ label: t('Try again'), onClick: () => void runAudit() }}
      />
    )
  return (
    <EmptyState
      compact
      testid="health-list-clear"
      mark={<CheckGlyph size={16} className="text-good" />}
      title={t('Nothing to fix here')}
    />
  )
}

// The Health view's list: the entries the audit found something wrong with,
// each once, with every issue it has. Under Reused they come in runs, one per
// shared password; under every other filter as one run, most urgent first.
// The search field narrows them as it does any list, and a query that leaves
// none says so in the words every list uses. Under "On this computer" it is
// the files instead (`Files`), which the audit has nothing to say about.
export default function HealthList() {
  const { t } = useTranslation()
  const audit = useVault(state => state.audit)
  const auditing = useVault(state => state.auditing)
  const filter = useUi(state => state.healthFilter)
  const query = useUi(state => state.query.trim())
  const runs = useHealthRows()

  if (filter === 'files') return <Files />
  if (!audit)
    return auditing ? (
      <EmptyState
        compact
        testid="health-list-loading"
        mark={<RefreshGlyph size={16} />}
        title={t('Checking passwords…')}
      />
    ) : (
      <EmptyState
        compact
        testid="health-list-failed"
        mark={<ShieldGlyph size={16} />}
        title={t('Couldn’t check your passwords')}
        primary={{ label: t('Try again'), onClick: () => void runAudit() }}
      />
    )
  // Nothing to score: the detail pane says so on its own (Body/Empty), so the
  // column stays blank rather than repeating it.
  if (Object.keys(audit).length === 0) return null
  if (runs.length === 0) return query ? <SearchEmpty query={query} type={null} /> : <Nothing />

  return (
    <div className="pb-6">
      {filter === 'reused'
        ? runs.map(run => <Cluster key={run[0].id} entries={run} />)
        : runs[0].map(entry => <Item key={entry.id} entry={entry} issues />)}
    </div>
  )
}
