import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import IconButton from '@/components/elements/IconButton'
import { Dropdown, DropdownGlyph, DropdownItem } from '@/components/elements/Dropdown'
import { ArrowRightGlyph, CopyGlyph, MoreGlyph } from '../../icons'
import { useTransferActions } from '../../Transfer/useTransferActions'

interface Props {
  ids: string[]
  busy: boolean
}

// The batch's "Move to…" and "Copy to…", under a menu of their own as on an
// entry's header. It opens upward: the bar sits at the foot of the column.
// Absent when there is no other lockbox the items can go to.
export default function TransferMenu({ ids, busy }: Props) {
  const { t } = useTranslation()
  const { onMove, onCopy } = useTransferActions(ids)
  const [open, setOpen] = useState(false)
  if (!onMove || !onCopy) return null

  const pick = (action: () => void) => () => {
    setOpen(false)
    action()
  }

  return (
    <div className="relative">
      <IconButton
        title={t('More actions')}
        expanded={open}
        disabled={busy}
        onClick={() => setOpen(!open)}
        testid="batch-more"
      >
        <MoreGlyph />
      </IconButton>
      {open && (
        <Dropdown className="right-0 bottom-full mb-2" onBlur={() => setOpen(false)}>
          <DropdownItem testid="batch-move" onClick={pick(onMove)}>
            <DropdownGlyph>
              <ArrowRightGlyph />
            </DropdownGlyph>
            {t('Move to…')}
          </DropdownItem>
          <DropdownItem testid="batch-copy" onClick={pick(onCopy)}>
            <DropdownGlyph>
              <CopyGlyph />
            </DropdownGlyph>
            {t('Copy to…')}
          </DropdownItem>
        </Dropdown>
      )}
    </div>
  )
}
