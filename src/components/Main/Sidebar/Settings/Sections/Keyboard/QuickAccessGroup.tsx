import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { usePrefs, setPref } from '@/store'
import { quickShortcutStatus, type QuickAccess, type ShortcutStatus } from '@/api/quick'
import { acceleratorHint, acceleratorOf, isGlobalChord, type Held } from '@/lib/accelerator'
import { isPC } from '@/lib/platform'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { CARD } from '@/components/elements/tokens'
import { SearchGlyph } from '@/components/Main/icons'
import KeyCapture from './KeyCapture'

/**
 * The global shortcut to the quick window: whether there is one, and which
 * chord it is. Unlike the app's chords it is heard while another app is in
 * front, so the OS can refuse it — another app holds it — and a Wayland
 * session may never pass it on; the row says which, from what Rust found when
 * it last applied the setting.
 */
export default function QuickAccessGroup() {
  const { t } = useTranslation()
  const quick = usePrefs(state => state.quickAccess)
  const [status, setStatus] = useState<ShortcutStatus | null>(null)
  // Why the last chord pressed here was not taken.
  const [note, setNote] = useState<string>()
  const label = t('Quick search')

  const read = useCallback(
    () =>
      quickShortcutStatus()
        .then(setStatus)
        .catch(() => {}),
    []
  )
  useEffect(() => {
    void read()
  }, [read])

  // Rust applies the setting before it answers the write, so the status read
  // after it is the new chord's.
  const change = (next: QuickAccess) => void setPref('quickAccess', next).then(read)

  const capture = (code: string, held: Held) => {
    if (!isGlobalChord(held))
      return setNote(t('Add a modifier, such as {{key}}', { key: isPC ? 'Ctrl' : '⌘' }))
    setNote(undefined)
    change({ ...quick, shortcut: acceleratorOf(code, held) })
  }

  const standing =
    status?.registration === 'refused'
      ? t('Another app is using this shortcut. Choose another.')
      : status?.wayland
        ? t('This desktop may not pass shortcuts on to apps. Quick search is also in the tray menu.')
        : undefined

  return (
    <div className={`${CARD} mb-7`} data-testid="settings-quick-access">
      <SettingsRow
        label={label}
        icon={<SearchGlyph size={16} />}
        iconActive={quick.enabled}
        description={t('Search your vault from any app.')}
        control={
          <Toggle
            name="quickAccess"
            checked={quick.enabled}
            onChange={enabled => change({ ...quick, enabled })}
            aria-label={label}
            testid="settings-quick-access-toggle"
          />
        }
      />
      {quick.enabled && (
        <SettingsRow
          label={t('Shortcut')}
          description={note ?? standing}
          testid="settings-quick-access-shortcut-row"
          control={
            <KeyCapture
              hint={acceleratorHint(quick.shortcut)}
              label={label}
              onCapture={capture}
              testid="settings-quick-access-shortcut"
            />
          }
        />
      )}
    </div>
  )
}
