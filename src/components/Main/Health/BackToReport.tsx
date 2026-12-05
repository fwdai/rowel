import { useTranslation } from 'react-i18next'
import { useUi, setNoEntry } from '@/store'
import { cx } from '@/utils/cx'
import { TEXT_LINK } from '@/components/elements/tokens'
import { ChevronLeftGlyph } from '../icons'

// The way back from an item opened in Health to the report it took the place
// of, named for where it leads. Only in Health: every other view's detail
// pane has nothing under the item to go back to.
export default function BackToReport() {
  const { t } = useTranslation()
  const health = useUi(state => state.view === 'health')

  if (!health) return null

  return (
    <button
      type="button"
      data-testid="health-back-to-report"
      onClick={setNoEntry}
      className={cx(TEXT_LINK, 'mb-3 -ml-1 flex items-center gap-0.5 text-sm font-medium')}
    >
      <ChevronLeftGlyph />
      {t('Lockbox health')}
    </button>
  )
}
