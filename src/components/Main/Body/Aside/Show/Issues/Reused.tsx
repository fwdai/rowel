import { Fragment, isValidElement, useMemo, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { getLocale } from '@/i18n'
import { kindOf } from '@/kinds'
import { openReused, useVault } from '@/store'
import { explained } from '@/health/issues'
import { reuseSiblings } from '@/health/rows'
import { joinList } from '@/utils/list'
import { cx } from '@/utils/cx'
import { ACTION } from '@/components/Main/Health/Report/IssueCard'
import { useVisibleEntries } from '@/components/Main/Body/List/useVisibleEntries'
import type { DetailProps } from './types'

// The most the list holds: every name up to three, past that two names and
// how many more — so it never ends on "and 1 more" where a name would fit.
const LISTED = 3

// Where the list goes in the translated sentence, which is split there, so a
// language that names the items first or last still gets to.
const SLOT = '\uE000'

// A link is a box of its own, so a line may break between it and the comma or
// full stop after it, and start with that. The punctuation is kept on the
// link's line instead.
const keepPunctuation = (parts: ReactNode[]): ReactNode[] =>
  parts.reduce<ReactNode[]>((out, part) => {
    const lead = typeof part === 'string' ? (part.match(/^\p{P}+/u)?.[0] ?? '') : ''
    const last = out[out.length - 1]
    if (!lead || !isValidElement(last) || last.type !== 'button') return [...out, part]
    const rest = (part as string).slice(lead.length)
    const held = (
      <span className="whitespace-nowrap">
        {last}
        {lead}
      </span>
    )
    return rest ? [...out.slice(0, -1), held, rest] : [...out.slice(0, -1), held]
  }, [])

// Which other items hold this password, each a link to it (see `openReused`
// for where it opens). The issue's general words stand in where no other
// holder is known: the audit gives no group to find them by, or theirs were
// rewritten and have no result until their audit lands.
export default function Reused({ issue, entry }: DetailProps) {
  const { t } = useTranslation()
  const items = useVault(state => state.items)
  const audit = useVault(state => state.audit)
  const visible = useVisibleEntries()
  const siblings = useMemo(
    () => (audit ? reuseSiblings(items, audit, entry.id) : []),
    [items, audit, entry.id]
  )

  if (siblings.length === 0 || !issue.itemText) return <p>{explained(t, issue)}</p>

  const named = siblings.length <= LISTED ? siblings : siblings.slice(0, LISTED - 1)
  const more = siblings.length - named.length
  const parts: ReactNode[] = named.map(sibling => (
    <button
      key={sibling.id}
      type="button"
      data-testid="entry-issue-sibling"
      onClick={() => openReused(sibling.id, visible.map(row => row.id))}
      // A long title is cut short rather than wrapped inside its own box.
      className={cx(ACTION, 'max-w-full align-bottom')}
    >
      <span className="truncate">{sibling.title || t(kindOf(sibling.type).untitledLabel)}</span>
    </button>
  ))
  if (more > 0)
    parts.push(
      <span key="more" data-testid="entry-issue-more">
        {t('{{count}} more items', { count: more })}
      </span>
    )

  const [before, after] = t(issue.itemText, { items: SLOT }).split(SLOT)
  const sentence = keepPunctuation([before, ...joinList(parts, getLocale()), after])

  return (
    <p>
      {sentence.map((part, index) => (
        <Fragment key={index}>{part}</Fragment>
      ))}
    </p>
  )
}
