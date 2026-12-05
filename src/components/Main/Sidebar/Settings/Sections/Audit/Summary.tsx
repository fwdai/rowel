import { useTranslation } from 'react-i18next'
import { useVault, setView, closeSettings } from '@/store'
import { VERDICTS, healthScore, healthyCount, verdictOf } from '@/health/score'
import { cx } from '@/utils/cx'
import Button from '@/components/elements/Button'
import ScoreRing from '@/components/elements/ScoreRing'
import { CARD, HERO_WASH, META } from '@/components/elements/tokens'

const openReport = () => {
  setView('health')
  closeSettings()
}

// Where the lockbox stands, in one line over the way to the report: the
// section is about how the lockbox is checked, and the findings are the
// Health view's to show. Drawn as the Sync section's summary is, the ring in
// its tile's place.
export default function Summary() {
  const { t } = useTranslation()
  const audit = useVault(state => state.audit)
  const verdict = audit && verdictOf(audit)
  const total = audit ? Object.keys(audit).length : 0

  const title = verdict
    ? t(VERDICTS[verdict])
    : audit
      ? t('Nothing to audit yet')
      : t('Checking passwords…')

  return (
    <section className="mb-7">
      <div data-testid="settings-health-summary" className={cx(CARD, HERO_WASH)}>
        <div className="flex items-center gap-4 p-5">
          <div className="flex-none text-text">
            <ScoreRing
              score={audit && healthScore(audit)}
              size={44}
              testid="settings-health-score"
            />
          </div>
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3.5 gap-y-2.5">
            <div className="min-w-0 flex-1 basis-40">
              <div
                data-testid="settings-health-verdict"
                className="text-md font-semibold tracking-display text-text"
              >
                {title}
              </div>
              {audit && total > 0 && (
                <div className={cx('mt-0.5', META)}>
                  {t('{{healthy}} of {{count}} passwords are healthy', {
                    healthy: healthyCount(audit),
                    count: total
                  })}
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
