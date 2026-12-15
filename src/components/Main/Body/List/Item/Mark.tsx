import { useTranslation } from 'react-i18next'
import { getLocale } from '@/i18n'
import { issueOf, toneOf, type IssueKind } from '@/health/issues'
import { cx } from '@/utils/cx'
import { joinList } from '@/utils/list'
import Tooltip from '@/components/elements/Tooltip'
import { TONE_DOT, TONE_INK } from '@/components/elements/tokens'
import { ShieldAlertGlyph } from '@/components/Main/icons'

/**
 * That the audit has something to say about a row's password, said quietly: a
 * shield in the tone of the most urgent issue, with every issue named in a
 * card under the pointer. What to do about them is on the item itself.
 */
export default function Mark({ kinds }: { kinds: IssueKind[] }) {
  const { t } = useTranslation()
  const tone = toneOf(kinds[0])
  const names = joinList(
    kinds.map(kind => t(issueOf(kind).title)),
    getLocale()
  ).join('')

  return (
    <Tooltip
      card
      content={
        <ul className="grid grid-cols-[auto_auto] items-center gap-x-3 gap-y-1.5">
          {kinds.map(kind => {
            const issue = issueOf(kind)
            return (
              <li key={kind} className="contents">
                <span className="flex items-center gap-2 font-medium">
                  <span
                    aria-hidden
                    className={cx('h-1.5 w-1.5 rounded-full', TONE_DOT[issue.tone])}
                  />
                  {t(issue.title)}
                </span>
                <span className="text-text2">{t(issue.brief)}</span>
              </li>
            )
          })}
        </ul>
      }
    >
      <span
        role="img"
        aria-label={`${t('Password issues')}: ${names}`}
        data-testid="entry-item-issues"
        data-tone={tone}
        className={cx('-m-1 grid flex-none place-items-center p-1', TONE_INK[tone])}
      >
        <ShieldAlertGlyph size={13} />
      </span>
    </Tooltip>
  )
}
