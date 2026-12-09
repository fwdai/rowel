import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { closePasswordConfirm, usePrefs, useUi } from '@/store'
import { FLOAT_PANEL } from '@/components/elements/tokens'
import { KeyGlyph } from '../icons'
import Form from './Form'

/**
 * The invitation to type the master password once. Biometric unlock gives way
 * to the password every few days, but only once a typed proof of it is on
 * record — so a device that only ever unlocks by biometrics is asked here,
 * once an unlock Rust said should ask has been entered (`enterMain`), and at
 * most once per launch.
 *
 * The update toast's card, centred under the top edge: below the line the copy
 * and notice pills come down to, and clear of the bottom corners, which are the
 * update's and the scan status's. It does not go by itself, so it must not sit
 * on a toast that does; and up there the on-screen keyboard its field brings
 * up never covers it, on a phone or a tablet. A labelled region rather than a
 * dialog: it takes no focus and blocks nothing, and Escape inside it is "Not
 * now".
 *
 * Not on the toasts' layer, though. They are above the dialogs because a
 * corner is clear of them; the middle of the top is where the command palette
 * and every modal put their own content. So the card is part of the page: above
 * its chrome, under any dialog that opens (`z-50`), and there again when the
 * dialog closes.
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
    <section
      aria-labelledby={titleId}
      data-testid="password-confirm"
      onKeyDown={event => {
        if (event.key !== 'Escape') return
        event.preventDefault()
        event.stopPropagation()
        closePasswordConfirm()
      }}
      className={`${FLOAT_PANEL} z-40 left-1/2 top-[calc(var(--safe-top)+4rem)] flex w-[calc(100%-2.5rem)] -translate-x-1/2 gap-3 p-4`}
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
    </section>
  )
}
