import type { ButtonHTMLAttributes } from 'react'
import { useTranslation } from 'react-i18next'
import { issueOf, type IssueKind, type Tone } from '@/health/issues'
import { cx } from '@/utils/cx'
import { ROW_LABEL, TONE_DOT, TONE_INK } from '@/components/elements/tokens'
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
      className="group flex w-full cursor-pointer items-center gap-2.5 py-2.5 text-left max-md:py-3"
    >
      <ShieldAlertGlyph className={cx('flex-none', TONE_INK[tone])} />
      <span className={cx('flex-none', ROW_LABEL)}>{t('Password issues')}</span>
      {!open && (
        <span
          data-testid="entry-issues-names"
          className="flex min-w-0 flex-wrap items-center gap-x-3 text-base text-text"
        >
          {kinds.map(kind => {
            const issue = issueOf(kind)
            return (
              <span key={kind} className="flex items-center gap-1.5">
                <span
                  aria-hidden
                  className={cx('h-1.5 w-1.5 flex-none rounded-full', TONE_DOT[issue.tone])}
                />
                {t(issue.title)}
              </span>
            )
          })}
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
