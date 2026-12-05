import { useTranslation } from 'react-i18next'
import { usePrefs, setBreachCheck } from '@/store'
import { useDisclosure } from '@/hooks/useDisclosure'
import Chip from '@/components/elements/Chip'
import SettingsGroup from '@/components/elements/SettingsGroup'
import SettingsRow from '@/components/elements/SettingsRow'
import Toggle from '@/components/elements/Toggle'
import { TEXT_LINK } from '@/components/elements/tokens'
import BreachExplainer from '@/components/Main/Health/BreachExplainer'
import { ActivityGlyph, LockGlyph, ShieldGlyph } from '@/components/Main/icons'

// Breach monitoring is the one monitor with a switch; weak and reused are
// worked out on the device from what it already holds, so they are simply on.
export default function Monitors() {
  const { t } = useTranslation()
  const breachCheck = usePrefs(state => state.breachCheck)
  const explainer = useDisclosure()

  return (
    <SettingsGroup label={t('Monitors')}>
      <SettingsRow
        label={t('Breach monitoring')}
        description={
          <>
            {t('Checks passwords against known leaks without revealing them.')}{' '}
            <button
              type="button"
              data-testid="settings-breach-explain"
              {...explainer.toggle}
              className={TEXT_LINK}
            >
              {explainer.open ? t('Hide details') : t('How it works')}
            </button>
          </>
        }
        icon={<ShieldGlyph />}
        iconActive={breachCheck}
        control={
          <Toggle
            name="breachCheck"
            checked={breachCheck}
            onChange={setBreachCheck}
            aria-label={t('Breach monitoring')}
            testid="settings-breach-toggle"
          />
        }
      >
        {explainer.open && (
          <BreachExplainer id={explainer.id} testid="settings-breach-explainer" />
        )}
      </SettingsRow>
      <SettingsRow
        label={t('Weak & reused passwords')}
        description={t('Checked on this device every time an item changes')}
        icon={<ActivityGlyph />}
        control={
          <Chip>
            <LockGlyph size={11} />
            {t('Always on')}
          </Chip>
        }
      />
    </SettingsGroup>
  )
}
