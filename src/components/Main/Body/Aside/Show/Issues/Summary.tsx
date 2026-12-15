import type { ButtonHTMLAttributes } from 'react'
import { useTranslation } from 'react-i18next'
import { issueOf, type IssueKind, type Tone } from '@/health/issues'
import { cx } from '@/utils/cx'
import { TONE_INK } from '@/components/elements/tokens'
import { ChevronDownGlyph, ShieldAlertGlyph } from '@/components/Main/icons'

interface Props {
  kinds: IssueKind[]
  tone: Tone
  open: boolean
  /** `useDisclosure`'s, for the lines this folds away. */
  toggle: ButtonHTMLAttributes<HTMLButtonElement>
}

/**
 * The notice as one line: that the password has issues, and — while the lines
 * that explain them are folded away — which. Pressing it anywhere unfolds them.
 */
export default function Summary({ kinds, tone, open, toggle }: Props) {
  const { t } = useTranslation()

  return (
    <button
      type="button"
      data-testid="entry-issues-toggle"
      {...toggle}
      className="group flex w-full cursor-pointer items-center gap-2.5 px-3.5 py-2.5 text-left focus-visible:-outline-offset-2 max-md:px-4 max-md:py-3"
    >
      <ShieldAlertGlyph className={cx('flex-none', TONE_INK[tone])} />
      <span className="flex-none text-base font-medium text-text">{t('Password issues')}</span>
      {!open && (
        <span data-testid="entry-issues-names" className="min-w-0 truncate text-sm text-text2">
          {kinds.map(kind => t(issueOf(kind).title)).join(' · ')}
        </span>
      )}
      <ChevronDownGlyph
        className={cx(
          'ml-auto flex-none text-text3 transition-[color,rotate] group-hover:text-text',
          open && 'rotate-180'
        )}
      />
    </button>
  )
}
