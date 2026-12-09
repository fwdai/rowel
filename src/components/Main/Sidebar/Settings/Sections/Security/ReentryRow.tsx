import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { REENTRY_DAYS } from '@/api/app'
import { useApp, usePrefs, setPref } from '@/store'
import SettingsRow from '@/components/elements/SettingsRow'
import Segmented from '@/components/elements/Segmented'
import { CalendarGlyph } from '@/components/Main/icons'

// Built per render so a locale switch retranslates.
const intervals = (t: TFunction) =>
  REENTRY_DAYS.map(days => ({ value: String(days), label: t('{{days}} days', { days }) }))

// How often biometric unlock gives way to the master password. Rust enforces
// it; this only picks the interval, and only while biometric unlock is on,
// since without it every unlock is the password anyway.
export default function ReentryRow() {
  const { t } = useTranslation()
  const enrolled = useApp(state => !!state.status?.biometric.available)
  const days = usePrefs(state => state.passwordReentryDays)

  if (!enrolled) return null

  const label = t('Ask for master password')

  return (
    <SettingsRow
      label={label}
      icon={<CalendarGlyph />}
      description={t(
        "How often biometric unlock asks you to type it instead, so you don't forget it"
      )}
      control={
        <Segmented
          name={label}
          options={intervals(t)}
          value={String(days)}
          onChange={value => setPref('passwordReentryDays', Number(value))}
          testidPrefix="settings-reentry"
        />
      }
    />
  )
}
