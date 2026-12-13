import { useTranslation } from 'react-i18next'
import type { LockboxEntry } from '@/api/across'
import { cx } from '@/utils/cx'
import ItemContent from '@/components/elements/ItemContent'
import { ROW_BOX } from '../../List/Item/layout'

interface Props {
  entry: LockboxEntry
  // The lockbox it is in, as its section names it.
  lockbox: string
  onOpen: () => void
}

// An item of another lockbox, drawn as the list draws its own rows — the kind's
// tile and lines, the star, the stamp — and opened by switching to its lockbox.
// A button rather than an option of the list: the list's selection and its
// arrows are the open lockbox's.
export default function Row({ entry, lockbox, onOpen }: Props) {
  const { t } = useTranslation()

  return (
    <button
      type="button"
      title={t('Open in {{lockbox}}', { lockbox })}
      data-testid="other-lockbox-item"
      onClick={onOpen}
      className={cx(
        ROW_BOX,
        'w-full border-transparent text-left hover:bg-hover focus-visible:bg-hover focus-visible:outline-none'
      )}
    >
      <ItemContent entry={entry} />
    </button>
  )
}
