import { useTranslation } from 'react-i18next'
import { useUi, useVault } from '@/store'
import type { Tone } from '@/health/issues'
import { alertOf, healthyCount, issueCounts } from '@/health/score'
import { cx } from '@/utils/cx'
import ViewButton from '../Sidebar/ViewButton'
import { ShieldRailGlyph } from '../icons'

const DOT: Record<Tone, string> = { bad: 'bg-bad', warn: 'bg-warn' }

// The rail's Health tile: a shield, with a dot on its shoulder when the audit
// found something — the bad ink while anything is breached, the warning ink
// for the rest, and nothing at all where nothing was found or before the first
// audit. It never says a lockbox is clean: that is the report's to say.
// The dot is ringed in the tile's own ground so it cuts into the glyph rather
// than sitting on it, and what it means is said in words to the tooltip and
// the tile's accessible name.
export default function Tile() {
  const { t } = useTranslation()
  const audit = useVault(state => state.audit)
  const selected = useUi(state => state.view === 'health')
  const tone = audit && alertOf(audit)
  const breached = audit && issueCounts(audit).breached

  const detail =
    tone === 'bad' && breached
      ? t('{{count}} breached passwords', { count: breached })
      : audit && tone === 'warn'
        ? t('{{count}} passwords need attention', {
            count: Object.keys(audit).length - healthyCount(audit)
          })
        : undefined

  return (
    <ViewButton view="health" label={t('Lockbox health')} detail={detail} testid="view-health">
      <ShieldRailGlyph />
      {tone && (
        <span
          aria-hidden
          data-testid="view-health-dot"
          data-tone={tone}
          className={cx(
            'absolute top-[7px] right-[7px] h-[7px] w-[7px] rounded-full ring-[1.5px]',
            DOT[tone],
            selected ? 'ring-lens' : 'ring-rail'
          )}
        />
      )}
    </ViewButton>
  )
}
