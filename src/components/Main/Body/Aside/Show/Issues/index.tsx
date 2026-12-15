import type { ComponentType } from 'react'
import { useTranslation } from 'react-i18next'
import type { Entry, EntryMeta } from '@/api/types'
import { explained, issueOf, toneOf, type IssueKind, type Tone } from '@/health/issues'
import { useDisclosure } from '@/hooks/useDisclosure'
import { isKnownKind } from '@/kinds'
import { useUi } from '@/store'
import { cx } from '@/utils/cx'
import { CARD_QUIET } from '@/components/elements/tokens'
import Actions from './Actions'
import Breached from './Breached'
import Line from './Line'
import Reused from './Reused'
import Summary from './Summary'
import type { DetailProps } from './types'
import { useIssues } from './useIssues'

// The card, lit faintly from its top-left corner in the worst issue's ink —
// `HERO_WASH`'s light, in the tone rather than the accent — so the block reads
// as a state of the item and not one more set of rows. The bad ink only while
// the password is breached.
const WASH: Record<Tone, string> = {
  bad: 'bg-[radial-gradient(120%_140%_at_0%_0%,color-mix(in_srgb,var(--c-bad)_8%,transparent),transparent_55%)]',
  warn: 'bg-[radial-gradient(120%_140%_at_0%_0%,color-mix(in_srgb,var(--c-warn)_8%,transparent),transparent_55%)]'
}

// The lines with more to say than the issue's own words: how often the
// password leaked, which items share it. Every other line says its words.
const DETAIL: Partial<Record<IssueKind, ComponentType<DetailProps>>> = {
  breached: Breached,
  reused: Reused
}

interface Props {
  entry: EntryMeta
  /** The decrypted entry, or null while `revealEntry` is still in flight. */
  revealed: Entry | null
}

/**
 * What the audit found wrong with this item's password, said on the item
 * itself — as a notice of one line (`Summary`) that unfolds into a line for
 * each issue in `ISSUES` order, then the way to fix it. Folded until asked
 * for, so an item whose password is what it is on purpose reads like any other
 * and no fix sits under the pointer; unfolded from the start in Health, where
 * the issues are what the item was opened for.
 *
 * Drawn from the metadata and the audit alone, so it is there with the title
 * rather than arriving with the rows; only "Open website" waits for the reveal.
 * Gone from a write until the audit of what was written lands, and for good if
 * that finds nothing — nothing here keeps a copy.
 */
export default function Issues({ entry, revealed }: Props) {
  const { t } = useTranslation()
  const { item, kinds } = useIssues(entry)
  const reviewing = useUi(state => state.view === 'health')
  const lines = useDisclosure(reviewing)

  if (!item || kinds.length === 0) return null
  const tone = toneOf(kinds[0])

  return (
    <section
      aria-label={t('Password issues')}
      data-testid="entry-issues"
      data-tone={tone}
      className={cx(CARD_QUIET, WASH[tone], 'mt-5')}
    >
      <Summary kinds={kinds} tone={tone} open={lines.open} toggle={lines.toggle} />
      {lines.open && (
        // Unfolds under the press that asked for it; already open, it is
        // simply there.
        <div id={lines.id} className={cx('grid', !reviewing && 'animate-unfold')}>
          <div className="min-h-0 overflow-hidden">
            <div className="px-3.5 pt-1 pb-3.5 max-md:px-4">
              <ul className="flex flex-col gap-2.5 max-md:gap-3">
                {kinds.map(kind => {
                  const issue = issueOf(kind)
                  const Detail = DETAIL[kind]
                  return (
                    <Line key={kind} issue={issue}>
                      {Detail ? (
                        <Detail issue={issue} entry={entry} item={item} />
                      ) : (
                        <p>{explained(t, issue)}</p>
                      )}
                    </Line>
                  )
                })}
              </ul>
              {isKnownKind(entry.type) && <Actions kinds={kinds} revealed={revealed} />}
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
