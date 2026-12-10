import { useTranslation } from 'react-i18next'
import type { EntryMeta } from '@/api/types'
import type { FillAsk, FillCandidate } from '@/api/browser'
import RadioList from '@/components/elements/RadioList'
import CardRow from '@/kinds/card/ListRow'
import CustomRow from '@/kinds/custom/ListRow'
import { TEMPLATES } from '@/kinds/custom/templates'

/** A candidate as its kind's list row reads an item: the title and the marks, never a value. */
const metaOf = (kind: FillAsk['kind'], candidate: FillCandidate, title: string): EntryMeta => ({
  id: candidate.id,
  type: kind === 'card' ? 'card' : 'custom',
  title,
  tags: [],
  urlHost: '',
  favorite: false,
  cardBrand: candidate.cardBrand,
  template: kind === 'address' ? TEMPLATES.address.id : undefined
})

/**
 * The open lockbox's cards or addresses, each drawn with its kind's own list
 * row — a card's network mark, title and last four digits; an address's
 * template mark and title — as a single choice. Nothing is picked to begin
 * with, so a yes is never given to an item the person did not choose.
 */
export default function ItemChoice({
  ask,
  untitled,
  value,
  onChange
}: {
  ask: FillAsk
  /** What an item with no title is called. */
  untitled: string
  value: string
  onChange: (id: string) => void
}) {
  const { t } = useTranslation()

  return (
    <div className="mt-4">
      <RadioList
        options={ask.candidates.map(candidate => {
          const meta = metaOf(ask.kind, candidate, candidate.title || untitled)
          return {
            value: candidate.id,
            label: meta.title,
            content:
              ask.kind === 'card' ? (
                <CardRow entry={meta} last4={candidate.last4} />
              ) : (
                <CustomRow entry={meta} />
              )
          }
        })}
        value={value}
        onChange={onChange}
        name={ask.kind === 'card' ? t('Credit card') : t('Address')}
        testidPrefix="browser-fill-item"
      />
    </div>
  )
}
