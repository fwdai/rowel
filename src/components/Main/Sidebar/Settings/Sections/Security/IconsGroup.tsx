import { useTranslation } from 'react-i18next'
import { usePrefs, setFetchIcons } from '@/store'
import SettingsGroup from '@/components/elements/SettingsGroup'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { ImageGlyph } from '@/components/Main/icons'

// The one switch over the two requests that tell an outside host something
// about the vault: a website's icon is asked of that website, and a passport's
// emblem of rowel.app, by issuing country. On by default. Rust is what honours
// it (`favicon::may_fetch`): off, both are answered from the lockbox's cache.
export default function IconsGroup() {
  const { t } = useTranslation()
  const on = usePrefs(state => state.fetchIcons)
  const label = t('Download icons')

  return (
    <SettingsGroup label={t('Icons')}>
      <SettingsRow
        label={label}
        icon={<ImageGlyph size={16} />}
        iconActive={on}
        description={t(
          'Website icons come from each saved site, and passport emblems from rowel.app. When off, Rowel asks for neither and shows only the icons it already has.'
        )}
        control={
          <Toggle
            name="fetchIcons"
            checked={on}
            onChange={setFetchIcons}
            aria-label={label}
            testid="settings-fetch-icons-toggle"
          />
        }
      />
    </SettingsGroup>
  )
}
