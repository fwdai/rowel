import { useTranslation } from 'react-i18next'
import { usePrefs, setPref } from '@/store'
import SettingsGroup from '@/components/elements/SettingsGroup'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { DownloadGlyph } from '@/components/Main/icons'

// Whether a new release is installed as soon as a check finds it, or only
// announced (`api/autoUpdate.ts`). Desktop only: the caller leaves it off a
// phone, which updates through its store.
export default function UpdatesGroup() {
  const { t } = useTranslation()
  const autoUpdate = usePrefs(state => state.autoUpdate)
  const label = t('Install updates automatically')

  return (
    <SettingsGroup label={t('Updates')}>
      <SettingsRow
        label={label}
        icon={<DownloadGlyph />}
        iconActive={autoUpdate}
        description={t(
          'New versions download in the background and apply on restart. When off, you are told about a new version and choose when to install it.'
        )}
        control={
          <Toggle
            name="autoUpdate"
            checked={autoUpdate}
            onChange={next => setPref('autoUpdate', next)}
            aria-label={label}
            testid="settings-auto-update-toggle"
          />
        }
      />
    </SettingsGroup>
  )
}
