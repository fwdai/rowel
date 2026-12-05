import { useTranslation } from 'react-i18next'
import { setView, closeSettings } from '@/store'
import { cx } from '@/utils/cx'
import Button from '@/components/elements/Button'
import ScoreRing from '@/components/elements/ScoreRing'
import { CARD, HERO_WASH, META } from '@/components/elements/tokens'
import { useVerdict } from '@/components/Main/Health/useVerdict'

const openReport = () => {
  setView('health')
  closeSettings()
}

// Where the lockbox stands, in the report's own verdict and line over the way to the report: the
// section is about how the lockbox is checked, and the findings are the
// Health view's to show. Drawn as the Sync section's summary is, the ring in
// its tile's place. Not on the phone: its Settings root leads with the same
// summary as the row into Health (`Compact/Settings/HealthRow`), one Back
// from here, so there the section is only how the lockbox is checked.
export default function Summary() {
  const { t } = useTranslation()
  const { score, title, line } = useVerdict()

  return (
    <section className="mb-7 max-md:hidden">
      <div data-testid="settings-health-summary" className={cx(CARD, HERO_WASH)}>
        <div className="flex items-center gap-4 p-5">
          <div className="flex-none text-text">
            <ScoreRing score={score} size={44} testid="settings-health-score" />
          </div>
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3.5 gap-y-2.5">
            <div className="min-w-0 flex-1 basis-40">
              <div
                data-testid="settings-health-verdict"
                className="text-md font-semibold tracking-display text-text"
              >
                {title}
              </div>
              {line && (
                <div data-testid="settings-health-line" className={cx('mt-0.5', META)}>
                  {line}
                </div>
              )}
            </div>
            <Button
              variant="pale"
              size="md"
              className="flex-none"
              testid="settings-open-health"
              onClick={openReport}
            >
              {t('Open report')}
            </Button>
          </div>
        </div>
      </div>
    </section>
  )
}
