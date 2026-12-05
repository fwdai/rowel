import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import type { EntryType } from '@/api/types'
import { useUi, useVault, setFilterType } from '@/store'
import { KINDS } from '@/kinds'
import { GridRailGlyph } from '../../icons'
import ScopeMenu from './ScopeMenu'

// All Items narrowed by kind: every kind, with how many items it has.
export default function KindScope({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const type = useUi(state => state.filterType)
  const items = useVault(state => state.items)
  const counts = useMemo(() => {
    const totals = new Map<EntryType, number>()
    for (const item of items) totals.set(item.type, (totals.get(item.type) ?? 0) + 1)
    return totals
  }, [items])

  return (
    <ScopeMenu
      all={{
        label: t('All Items'),
        glyph: <GridRailGlyph size={16} stroke={1.7} />,
        count: items.length
      }}
      heading={t('Kinds')}
      options={KINDS.map(kind => ({
        value: kind.type,
        label: t(kind.pluralLabel),
        glyph: <kind.Glyph size={16} stroke={1.7} />,
        count: counts.get(kind.type) ?? 0
      }))}
      value={type}
      onPick={setFilterType}
      onClose={onClose}
    />
  )
}
