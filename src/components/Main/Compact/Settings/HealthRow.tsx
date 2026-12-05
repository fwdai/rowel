import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { closeSettings, setHealthFilter, setView } from '@/store'
import { cx } from '@/utils/cx'
import ScoreRing from '@/components/elements/ScoreRing'
import { CARD, HERO_WASH } from '@/components/elements/tokens'
import { useVerdict } from '../../Health/useVerdict'
import { ChevronRightGlyph } from '../../icons'

/**
 * The head of the Settings root: how the lockbox stands, as the row into
 * Health — the score ring in a row tile's place, the verdict and its line,
 * the chevron. Taller than the rows under it, and on the hero wash a section's
 * lead card wears (the state of the place, not a setting), as iOS leads its
 * Settings with the account. The tab bar has no slot for Health, so this is
 * its way in: two taps from anywhere.
 *
 * It leaves Settings for the view, as the Archive's row does, and lands on the
 * report with nothing narrowed. Health may still be the view under Settings
 * (the Settings tab leaves `view` where it was), and `setView` keeps the
 * filter of a view entered again from itself, so the filter is reset here.
 *
 * Named for where it goes; what it says about the lockbox is its description.
 */
export default function HealthRow() {
  const { t } = useTranslation()
  const { verdict, score, title, line } = useVerdict()
  const nameId = useId()
  const titleId = useId()
  const lineId = useId()

  const open = () => {
    setView('health')
    setHealthFilter('all')
    closeSettings()
  }

  return (
    <div className={cx(CARD, HERO_WASH)}>
      <button
        type="button"
        data-testid="settings-health-row"
        aria-labelledby={nameId}
        aria-describedby={cx(titleId, line && lineId)}
        onClick={open}
        className="flex w-full cursor-pointer items-center gap-3.5 py-3.5 pr-3 pl-4 text-left transition-colors active:bg-hover"
      >
        <span id={nameId} className="sr-only">
          {t('Lockbox health')}
        </span>
        <span aria-hidden className="flex-none text-text">
          <ScoreRing score={score} size={52} testid="settings-health-row-score" />
        </span>
        <span className="min-w-0 flex-1">
          {/* Without a verdict yet, in the secondary ink, as the report's own. */}
          <span
            id={titleId}
            className={cx(
              'block text-lg font-semibold tracking-display',
              verdict ? 'text-text' : 'text-text2'
            )}
          >
            {title}
          </span>
          {line && (
            <span id={lineId} className="mt-0.5 block text-base text-text2">
              {line}
            </span>
          )}
        </span>
        <ChevronRightGlyph className="flex-none text-text3" />
      </button>
    </div>
  )
}
