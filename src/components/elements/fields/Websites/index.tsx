import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { Website } from '@/api/types'
import { cx } from '@/utils/cx'
import AddAction from '../../AddAction'
import { ACTION_ROW } from '../../tokens'
import { useFields } from '../context'
import { VALUE_START } from '../Row'
import WebsiteRow from './Row'
import { DEFAULT_RULE, hasList, isPlain, websitesOf } from './websites'

/**
 * A login's websites, in both modes, where its one website row used to be:
 * one row each, first one first. The first is the login's own — the one the
 * list, the favicon and search go by — and the rows are not reordered.
 *
 * Reading, a row per website with an address, and nothing when there is
 * none. Editing, a row per website, the rule and the remove in each rail,
 * and "Add website" under the last, at the addresses' inset.
 *
 * Every edit writes both draft keys the list lives in: `website`, the first
 * row's address — which the core keeps where the two disagree, so a list
 * written without it would lose its first row's edit — and `websites`, which
 * a login keeps only while its rows say more than `website` does alone
 * (`isPlain`), so a login on one website under the default rule edits and
 * saves exactly as it did before there were lists.
 */
export default function Websites() {
  const { t } = useTranslation()
  const { entry, set } = useFields()
  const rows = websitesOf(entry)
  // The row the last "Add website" made, which takes the caret as it mounts.
  const [added, setAdded] = useState<number | null>(null)

  const write = (next: Website[]) => {
    set?.('website', next[0]?.url ?? '')
    // A login with no list is left without one while there is still nothing
    // to keep in it; one that had a list is told when it has none any more.
    if (!isPlain(next)) set?.('websites', next)
    else if (hasList(entry)) set?.('websites', [])
  }

  if (!set) {
    const shown = rows.filter(row => row.url.trim() !== '')
    return shown.map((website, index) => (
      <WebsiteRow key={index} website={website} index={index} />
    ))
  }

  const append = () => {
    write([...rows, { url: '', match: DEFAULT_RULE }])
    setAdded(rows.length)
  }

  return (
    <>
      {rows.map((website, index) => (
        // Position is the only identity a row has: two may share an address
        // while one is being typed.
        <WebsiteRow
          key={index}
          website={website}
          index={index}
          onChange={next => write(rows.map((row, i) => (i === index ? next : row)))}
          onRemove={
            rows.length > 1 ? () => write(rows.filter((_, i) => i !== index)) : undefined
          }
          autoFocus={index === added}
        />
      ))}
      {/* At the addresses' inset, under the last one: the accent text line on
          the desktop, the dashed pill on the phone. */}
      <div className="px-3.5 pb-3 max-md:px-4 max-md:pb-2">
        <div className={cx(VALUE_START, 'max-md:pl-0')}>
          <AddAction
            label={t('Add website')}
            testid="add-website"
            onClick={append}
            className={cx('h-6', ACTION_ROW)}
          />
        </div>
      </div>
    </>
  )
}
