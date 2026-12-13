import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useUi, useVault, setFilterType } from '@/store'
import { KINDS } from '@/kinds'
import { GridRailGlyph } from '../../icons'
import ScopeMenu, { type ScopeProps } from './ScopeMenu'

// All Items narrowed by kind: every kind, with how many items it has.
export default function KindScope(props: ScopeProps) {
  const { t } = useTranslation()
  const type = useUi(state => state.filterType)
  const items = useVault(state => state.items)
  // By the row's own type: an item of a kind this build does not know counts
  // toward All Items and has no option of its own.
  const counts = useMemo(() => {
    const totals = new Map<string, number>()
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
      {...props}
    />
  )
}
