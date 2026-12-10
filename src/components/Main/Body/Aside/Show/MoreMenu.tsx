import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import IconButton from '@/components/elements/IconButton'
import { Dropdown, DropdownGlyph, DropdownItem } from '@/components/elements/Dropdown'
import {
  ArchiveGlyph,
  ArrowRightGlyph,
  CopyGlyph,
  HistoryGlyph,
  MoreGlyph,
  PencilGlyph,
  ShareGlyph
} from '../../../icons'

interface Props {
  onDelete: () => void
  /**
   * Given, Edit is the menu's first item. Both shells fold Edit under the menu
   * for a live entry; optional because a tombstone has nothing to edit.
   */
  onEdit?: () => void
  /**
   * Given, the entry can be handed to someone else. Optional because a
   * tombstone cannot be shared — there is nothing left to seal — and because
   * whether the menu offers it is the caller's call, not this menu's.
   */
  onShare?: () => void
  /**
   * Given, the entry can go to another lockbox: moved out of this one, or
   * copied. Optional because the caller knows whether there is a lockbox it
   * can go to.
   */
  onMove?: () => void
  onCopy?: () => void
  /**
   * Given, the entry's past versions on this device can be opened. Left out
   * when it has none, and for a kind this build cannot draw them in.
   */
  onHistory?: () => void
  /** The trigger's own dress — the phone's nav row wants a 44px target. */
  className?: string
  /** Placement of the panel against the trigger (see Dropdown). */
  menu?: string
}

// The overflow menu of a live entry: editing it, sharing it, sending it to
// another lockbox, its history, and archiving it. Archiving is two-press by
// design — the first press arms the row ("Archive entry?"), the second
// executes; closing or reopening the menu disarms. Both shells mount this one
// menu, so the confirm dance is written once.
export default function MoreMenu({
  onDelete,
  onEdit,
  onShare,
  onMove,
  onCopy,
  onHistory,
  className = 'border border-line2 hover:border-accent-line',
  menu = 'right-0 top-8'
}: Props) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [armed, setArmed] = useState(false)

  const toggle = () => {
    setOpen(!open)
    setArmed(false)
  }

  const pick = (action: () => void) => () => {
    setOpen(false)
    action()
  }

  const confirm = () => {
    setOpen(false)
    setArmed(false)
    onDelete()
  }

  return (
    <div className="relative">
      <IconButton
        title={t('More actions')}
        active={open}
        expanded={open}
        onClick={toggle}
        className={className}
        testid="more-actions-button"
      >
        <MoreGlyph />
      </IconButton>
      {open && (
        <Dropdown className={menu} onBlur={toggle}>
          {onEdit && (
            <DropdownItem
              testid="edit-entry-button"
              onClick={() => {
                setOpen(false)
                onEdit()
              }}
            >
              <DropdownGlyph>
                <PencilGlyph />
              </DropdownGlyph>
              {t('Edit')}
            </DropdownItem>
          )}
          {onShare && (
            <DropdownItem
              testid="share-entry-button"
              onClick={() => {
                setOpen(false)
                onShare()
              }}
            >
              <DropdownGlyph>
                <ShareGlyph />
              </DropdownGlyph>
              {t('Share…')}
            </DropdownItem>
          )}
          {onMove && (
            <DropdownItem testid="move-entry-button" onClick={pick(onMove)}>
              <DropdownGlyph>
                <ArrowRightGlyph />
              </DropdownGlyph>
              {t('Move to…')}
            </DropdownItem>
          )}
          {onCopy && (
            <DropdownItem testid="copy-entry-button" onClick={pick(onCopy)}>
              <DropdownGlyph>
                <CopyGlyph />
              </DropdownGlyph>
              {t('Copy to…')}
            </DropdownItem>
          )}
          {onHistory && (
            <DropdownItem testid="entry-history-button" onClick={pick(onHistory)}>
              <DropdownGlyph>
                <HistoryGlyph />
              </DropdownGlyph>
              {t('History')}
            </DropdownItem>
          )}
          {/* Same element for both presses: arm, then confirm. A rule above it
              keeps the destructive item off the others' heels. */}
          <DropdownItem
            danger
            separated={!!onEdit || !!onShare || !!onMove || !!onCopy || !!onHistory}
            testid={armed ? 'delete-entry-confirm' : 'delete-entry-button'}
            onClick={armed ? confirm : () => setArmed(true)}
          >
            <DropdownGlyph>
              <ArchiveGlyph />
            </DropdownGlyph>
            {armed ? t('Archive entry?') : t('Archive')}
          </DropdownItem>
        </Dropdown>
      )}
    </div>
  )
}
