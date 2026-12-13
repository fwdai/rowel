import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { autoUpdate, FloatingPortal, offset, shift, useFloating } from '@floating-ui/react'
import { cx } from '@/utils/cx'
import { menuRoom, type MenuRoom } from '@/utils/menuRoom'
import {
  Dropdown,
  DropdownCheck,
  DropdownGlyph,
  DropdownItem,
  DropdownLabel
} from '../../Dropdown'
import IconButton from '../../IconButton'
import { META } from '../../tokens'
import { MatchSiteGlyph } from '../../../Main/icons'
import { isDefaultRule, ruleOf, RULES } from './rules'
import type { Rule } from './websites'

interface Props {
  /** The website's rule as stored: one of `Rule`, or a newer build's. */
  match: string
  /** The row's position, for its testids. */
  index: number
  onChange: (rule: Rule) => void
}

// Kept clear of the edges of what it has to stay inside, as a tooltip is.
const EDGE = 8

/**
 * Which pages a website is filled on, picked in the row's rail: a glyph, as
 * every rail control is, that lights in the accent once the rule is not the
 * default — the way the conceal eye does — and opens the three rules, each
 * with the one line that says what it fills.
 *
 * The rows sit in a card that clips its overflow, so the menu is portaled and
 * hung off the trigger by floating-ui, opening to the side with more room in
 * the pane that scrolls around it (`menuRoom`) and capped to that room.
 */
export default function RuleMenu({ match, index, onChange }: Props) {
  const { t } = useTranslation()
  const [side, setSide] = useState<MenuRoom>()
  const open = side !== undefined
  const current = ruleOf(match)
  const Glyph = current?.Glyph ?? MatchSiteGlyph
  const name = current ? t(current.label) : match

  const {
    refs: { setReference, setFloating, domReference },
    floatingStyles
  } = useFloating({
    open,
    placement: side?.up ? 'top-end' : 'bottom-end',
    // Positioned by top/left rather than a transform: a transformed box would
    // hold the menu's fixed scrim to itself instead of the window.
    transform: false,
    whileElementsMounted: autoUpdate,
    middleware: [offset(4), shift({ padding: EDGE })]
  })

  const toggle = () => {
    const trigger = domReference.current
    setSide(open || !(trigger instanceof HTMLElement) ? undefined : menuRoom(trigger))
  }

  const pick = (rule: Rule) => {
    setSide(undefined)
    onChange(rule)
  }

  return (
    <div ref={setReference} className="flex-none">
      <IconButton
        title={t('Autofill: {{rule}}', { rule: name })}
        expanded={open}
        active={!isDefaultRule(match)}
        testid={`website-rule-${index}`}
        onClick={toggle}
      >
        <Glyph />
      </IconButton>
      {open && (
        <FloatingPortal>
          <div
            ref={setFloating}
            style={floatingStyles}
            className="z-50 w-[272px] max-w-[calc(100vw-16px)]"
          >
            <Dropdown
              onBlur={() => setSide(undefined)}
              listMaxHeight={side.room}
              className={cx('inset-x-0', side.up ? 'bottom-0 origin-bottom' : 'top-0')}
            >
              <DropdownLabel>{t('Autofill')}</DropdownLabel>
              {RULES.map(({ rule, label, hint, Glyph: RuleGlyph }) => (
                <DropdownItem
                  key={rule}
                  checked={rule === match}
                  testid={`website-rule-${index}-${rule}`}
                  onClick={() => pick(rule)}
                  className="py-1.5"
                >
                  <DropdownGlyph>
                    <RuleGlyph />
                  </DropdownGlyph>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate">{t(label)}</span>
                    <span className={cx('block truncate', META)}>{t(hint)}</span>
                  </span>
                  <DropdownCheck on={rule === match} />
                </DropdownItem>
              ))}
            </Dropdown>
          </div>
        </FloatingPortal>
      )}
    </div>
  )
}
