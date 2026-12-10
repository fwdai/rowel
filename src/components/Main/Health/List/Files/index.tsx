import { useTranslation } from 'react-i18next'
import { checkPlaintext, usePlaintext, useUi } from '@/store'
import type { PlaintextFinding } from '@/api/plaintext'
import { tildify } from '@/utils/tildify'
import EmptyState from '@/components/elements/EmptyState'
import { SearchEmpty } from '../../../Body/Empty/variants'
import { CheckGlyph, LaptopGlyph } from '../../../icons'
import Row from './Row'

const matches = (finding: PlaintextFinding, home: string, query: string) =>
  [tildify(finding.path, home), ...finding.names].some(text => text.toLowerCase().includes(query))

// The Health list under "On this computer": a row per file the last check
// found keeping a secret in plain text, in the order Rust reported them —
// the `.env` files, then the SSH keys, then the three credential files. The
// search field narrows them by path and variable name.
export default function Files() {
  const { t } = useTranslation()
  const scan = usePlaintext(state => state.scan)
  const checking = usePlaintext(state => state.checking)
  const query = useUi(state => state.query.trim())

  if (!scan)
    return (
      <EmptyState
        compact
        testid="plaintext-list-unchecked"
        mark={<LaptopGlyph size={16} />}
        title={checking ? t('Checking…') : t('Not checked yet')}
        primary={
          checking
            ? undefined
            : { label: t('Check now'), onClick: () => void checkPlaintext() }
        }
      />
    )

  const findings = query
    ? scan.findings.filter(finding => matches(finding, scan.home, query.toLowerCase()))
    : scan.findings
  if (findings.length === 0)
    return query ? (
      <SearchEmpty query={query} type={null} />
    ) : (
      <EmptyState
        compact
        testid="plaintext-list-clear"
        mark={<CheckGlyph size={16} className="text-good" />}
        title={t('Nothing found')}
      />
    )

  return (
    <div className="pb-6">
      {findings.map(finding => (
        <Row key={finding.path} finding={finding} home={scan.home} />
      ))}
    </div>
  )
}
