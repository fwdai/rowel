import { useTranslation } from 'react-i18next'
import SwitchRow from './SwitchRow'

interface Props {
  value: boolean
  onChange: (next: boolean) => void
  disabled?: boolean
  testidPrefix: string
}

// Whether the browser extension and iOS AutoFill offer this lockbox's logins
// while another lockbox is open: on by default. The open lockbox fills
// whatever this says, so the note speaks of working in another one.
export default function FillToggle({ value, onChange, disabled, testidPrefix }: Props) {
  const { t } = useTranslation()
  return (
    <SwitchRow
      label={t('Fill from this lockbox when another is open')}
      note={t('Your browser and AutoFill offer its logins while you work in another lockbox.')}
      name="fill"
      value={value}
      onChange={onChange}
      disabled={disabled}
      testid={`${testidPrefix}-fill`}
    />
  )
}
