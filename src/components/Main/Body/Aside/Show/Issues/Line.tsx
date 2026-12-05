import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { Issue } from '@/health/issues'
import { cx } from '@/utils/cx'
import { TONE_DOT } from '@/components/elements/tokens'

// The name column is the field rows' label column, sigil and gap together
// (w-32 + 12 + w-4, see fields/Row), so the words start where the values in
// the card below do. Where the rows fold — a narrow pane, the phone — the name
// goes over its words instead, as a row's label goes over its value. Stretched
// there, so the words take the card's width and no wider: sized to their
// content, a long item name they cannot break would push them past the edge.
const FOLD = cx(
  '@max-[420px]:flex-col @max-[420px]:items-stretch @max-[420px]:gap-0.5',
  'max-md:flex-col max-md:items-stretch max-md:gap-0.5'
)
const NAME_FOLD = '@max-[420px]:w-auto max-md:w-auto'

// One issue in an item's banner: its name, after a dot in its tone, and what
// it means for this password. The name is the report's title for the issue,
// so the tone is never said by the colour alone. The dot hangs in the name's
// padding rather than sitting in a flex row with it, so the name keeps a text
// baseline for the words beside it to sit on.
export default function Line({ issue, children }: { issue: Issue; children: ReactNode }) {
  const { t } = useTranslation()

  return (
    <li data-testid={`entry-issue-${issue.kind}`} className={cx('flex items-baseline gap-3', FOLD)}>
      <span
        className={cx(
          'relative w-39 flex-none pl-4 text-base font-semibold text-text',
          NAME_FOLD
        )}
      >
        <span
          aria-hidden
          className={cx(
            'absolute top-1/2 left-0 h-2 w-2 -translate-y-1/2 rounded-full',
            TONE_DOT[issue.tone]
          )}
        />
        {t(issue.title)}
      </span>
      <div className="min-w-0 flex-1 text-sm text-text2">{children}</div>
    </li>
  )
}
