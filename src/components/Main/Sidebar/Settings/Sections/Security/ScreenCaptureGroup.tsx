import { useTranslation } from 'react-i18next'
import { usePrefs, setPref } from '@/store'
import { isMacOS, isWindows } from '@/lib/platform'
import SettingsGroup from '@/components/elements/SettingsGroup'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { CameraGlyph } from '@/components/Main/icons'

// With "Allow screenshots" off, the default, Rust asks the system to leave the
// window out of screen captures (`window::content_protected`). Only macOS and
// Windows have a way, so the group is nowhere else. What the request stops
// differs between the two, and the line under the switch says which.
export default function ScreenCaptureGroup() {
  const { t } = useTranslation()
  const allowed = usePrefs(state => state.allowScreenshots)
  if (!isMacOS && !isWindows) return null
  const label = t('Allow screenshots')

  return (
    <SettingsGroup label={t('Screen capture')}>
      <SettingsRow
        label={label}
        icon={<CameraGlyph />}
        iconActive={allowed}
        description={
          isMacOS
            ? t(
                'When off, Rowel asks macOS to keep its window out of screen captures. Recent macOS versions often capture it anyway, full-screen screenshots included.'
              )
            : t(
                'When off, screenshots, recordings and screen sharing leave the Rowel window out. A photo of the screen still shows it.'
              )
        }
        control={
          <Toggle
            name="allowScreenshots"
            checked={allowed}
            onChange={next => setPref('allowScreenshots', next)}
            aria-label={label}
            testid="settings-allow-screenshots-toggle"
          />
        }
      />
    </SettingsGroup>
  )
}
