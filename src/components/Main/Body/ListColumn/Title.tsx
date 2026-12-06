import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useUi, type View } from '@/store'
import { cx } from '@/utils/cx'
import { menuRoom } from '@/utils/menuRoom'
import { ChevronDownGlyph } from '../../icons'
import { useListTitle } from './useListTitle'
import KindScope from './KindScope'
import IssueScope from '../../Health/List/IssueScope'

// The views whose list can be narrowed, and the menu each is narrowed from.
const SCOPES: Partial<Record<View, typeof KindScope>> = {
  items: KindScope,
  health: IssueScope
}

export default function Title({ className = 'text-xl' }: { className?: string }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  // Measured as the menu opens: how far it may run under the title.
  const [room, setRoom] = useState<number>()
  const button = useRef<HTMLButtonElement>(null)
  const title = useListTitle()
  const Scope = SCOPES[useUi(state => state.view)]

  const words = cx('min-w-0 truncate font-semibold tracking-display text-text', className)

  if (!Scope)
    return (
      <div data-testid="list-title" className={cx('flex-1', words)}>
        {title}
      </div>
    )

  return (
    <div className="relative min-w-0 flex-1">
      <button
        type="button"
        data-testid="list-title"
        aria-haspopup="menu"
        aria-expanded={open}
        title={t('Choose what to show')}
        ref={button}
        onClick={() => {
          if (!open && button.current) setRoom(menuRoom(button.current).room)
          setOpen(!open)
        }}
        className={cx(
          '-mx-2.5 -my-1 flex max-w-full cursor-pointer items-center gap-2 rounded-sm py-1 pl-2.5 pr-2 transition-colors',
          open ? 'bg-sel' : 'hover:bg-hover'
        )}
      >
        <span className={words}>{title}</span>
        <span
          className={cx('flex-none text-text2 transition-transform', open && 'rotate-180')}
        >
          <ChevronDownGlyph stroke={2} />
        </span>
      </button>
      {open && <Scope room={room} onClose={() => setOpen(false)} />}
    </div>
  )
}
