import { useTranslation } from 'react-i18next'
import Panel from '@/components/elements/Panel'

// Where the rows go, on an item of a kind this build does not know: a newer
// build wrote it, and only a newer build can show what it holds.
export default function UpdateToOpen() {
  const { t } = useTranslation()

  return (
    <Panel className="mt-5 px-3.5 py-3 max-md:px-4">
      <p data-testid="entry-update-to-open" className="text-base text-text2">
        {t('Update Rowel to open this item')}
      </p>
    </Panel>
  )
}
