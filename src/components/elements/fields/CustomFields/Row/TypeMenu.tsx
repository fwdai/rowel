import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ExtraField } from '@/api/types'
import { cx } from '@/utils/cx'
import { menuRoom, type MenuRoom } from '@/utils/menuRoom'
import { Dropdown, DropdownCheck, DropdownGlyph, DropdownItem } from '../../../Dropdown'
import IconButton from '../../../IconButton'
import { FIELD_TYPE_GLYPHS, FIELD_TYPE_LABELS, FIELD_TYPES, shownType, withType } from '../types'

interface Props {
  field: ExtraField
  index: number
  onChange: (next: ExtraField) => void
  /** The rail control's own dress (see `Row`). */
  className?: string
}

/**
 * The editor's rail control that says what a custom field holds: the type's
 * glyph, opening a menu of the seven. Picking one retypes the field and keeps
 * its value. It stands where the conceal eye stood, and lights in the accent
 * for a secret as the eye did.
 */
export default function TypeMenu({ field, index, onChange, className }: Props) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [side, setSide] = useState<MenuRoom>()
  const anchor = useRef<HTMLDivElement>(null)
  const current = shownType(field)
  const Glyph = FIELD_TYPE_GLYPHS[current]

  const toggle = () => {
    if (!open && anchor.current) setSide(menuRoom(anchor.current))
    setOpen(!open)
  }

  return (
    <div ref={anchor} className="relative">
      <IconButton
        title={t('Field type: {{type}}', { type: t(FIELD_TYPE_LABELS[current]) })}
        active={current === 'secret'}
        expanded={open}
        testid={`type-extra-${index}`}
        onClick={toggle}
        className={className}
      >
        <Glyph />
      </IconButton>
      {open && (
        <Dropdown
          onBlur={() => setOpen(false)}
          className={cx('right-0', side?.up ? 'bottom-full mb-1 origin-bottom' : 'top-full mt-1')}
          listMaxHeight={side?.room}
        >
          {FIELD_TYPES.map(type => {
            const Mark = FIELD_TYPE_GLYPHS[type]
            return (
              <DropdownItem
                key={type}
                checked={type === current}
                testid={`type-extra-${index}-${type}`}
                onClick={() => {
                  setOpen(false)
                  if (type !== current) onChange(withType(field, type))
                }}
              >
                <DropdownGlyph>
                  <Mark />
                </DropdownGlyph>
                <span className="min-w-0 flex-1 truncate">{t(FIELD_TYPE_LABELS[type])}</span>
                <DropdownCheck on={type === current} />
              </DropdownItem>
            )
          })}
        </Dropdown>
      )}
    </div>
  )
}
