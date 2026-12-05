import { useTranslation } from 'react-i18next'
import { cx } from '@/utils/cx'
import { LABEL } from '@/components/elements/tokens'
import Checked from './Checked'
import CheckAgain from './CheckAgain'

// The report's heading, how fresh it is, and the way to run it again.
export default function Header() {
  const { t } = useTranslation()

  return (
    <div className="flex items-center gap-2">
      <h2 className={cx(LABEL, 'min-w-0 flex-1 truncate')}>{t('Lockbox health')}</h2>
      <Checked />
      <CheckAgain />
    </div>
  )
}
