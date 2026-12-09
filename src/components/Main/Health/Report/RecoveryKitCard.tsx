import { useTranslation } from 'react-i18next'
import { openSettings, useApp } from '@/store'
import { cx } from '@/utils/cx'
import { CARD, TEXT_LINK } from '@/components/elements/tokens'
import { ShieldGlyph } from '../../icons'

/**
 * A vault with no recovery kit is one forgotten password from gone: said in
 * the report as one card of its own between the score and the issues — it is
 * about the vault, not about any item — with the way to Settings › Security,
 * where a kit is made. Not drawn for a vault that has one, or cannot.
 */
export default function RecoveryKitCard() {
  const { t } = useTranslation()
  const none = useApp(state => state.status?.recoveryKit.state === 'none')
  if (!none) return null

  return (
    <div data-testid="health-recovery-kit" className={cx(CARD, 'mt-6 max-md:mt-5')}>
      <div className="flex items-start gap-3.5 px-5 py-4">
        <span className="grid h-8 w-8 flex-none place-items-center rounded-sm bg-tile text-warn">
          <ShieldGlyph size={16} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-base font-semibold text-text">{t('No recovery kit')}</div>
          <p className="mt-0.5 text-base text-text2">
            {t('If you forget your master password, nothing can open this vault.')}{' '}
            <button
              type="button"
              data-testid="health-recovery-kit-make"
              className={TEXT_LINK}
              onClick={() => openSettings('security')}
            >
              {t('Make a recovery kit')}
            </button>
          </p>
        </div>
      </div>
    </div>
  )
}
