import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { usePrefs, useUi } from '@/store'
import { TOAST } from '@/components/elements/tokens'
import { KeyGlyph } from '../icons'
import Form from './Form'

/**
 * The invitation to type the master password once. Biometric unlock gives way
 * to the password every few days, but only once a typed proof of it is on
 * record — so a device that only ever unlocks by biometrics is asked here,
 * once an unlock Rust said should ask has been entered (`enterMain`), and
 * "Not now" lasts until the next one.
 *
 * The update toast's card, in the corner the scan status uses (bottom-right is
 * the update's). On the phone it hangs from the top instead, clear of the tab
 * bar and of the keyboard its field brings up.
 */
export default function ConfirmPassword() {
  const open = useUi(state => state.passwordConfirm)
  return open ? <Card /> : null
}

function Card() {
  const { t } = useTranslation()
  const titleId = useId()
  const days = usePrefs(state => state.passwordReentryDays)

  return (
    <div
      role="status"
      aria-labelledby={titleId}
      data-testid="password-confirm"
      className={`${TOAST} bottom-5 left-5 flex gap-3 p-4 max-md:right-5 max-md:bottom-auto max-md:top-[calc(var(--safe-top)+1rem)] max-md:max-w-none`}
    >
      <KeyGlyph size={18} className="mt-0.5 flex-none text-accent" />
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <strong id={titleId} className="text-base">
          {t('Confirm your Master Password')}
        </strong>
        <span className="text-base text-text2">
          {t(
            "Type it once now, and Rowel will ask for it every {{days}} days so you don't forget it.",
            { days }
          )}
        </span>
        <Form />
      </div>
    </div>
  )
}
