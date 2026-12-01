import { useTranslation } from 'react-i18next'
import { cx } from '@/utils/cx'
import { ArrowRightGlyph, CheckGlyph } from '@/components/Main/icons'

interface Props {
  /** There is something to submit: the button fills with the field's ink. */
  armed: boolean
  pending?: boolean
  success?: boolean
  onClick: () => void
}

// The card's way forward for a pointer, where Enter is the keyboard's: an
// arrow that waits pale while the field is empty and fills with the field's
// own indigo once there is something to send. It then tells the attempt's
// story in place — a spinner while the passphrase is verified, a check when it
// opened the vault.
export default function Submit({ armed, pending, success, onClick }: Props) {
  const { t } = useTranslation()

  return (
    <button
      type="button"
      aria-label={t('Continue')}
      data-testid="masterpass-submit"
      onClick={onClick}
      className={cx(
        'animate-fade pointer-events-auto grid h-[34px] w-[34px] cursor-pointer place-items-center rounded-[9px] transition-[color,box-shadow,transform] active:scale-[0.93]',
        armed
          ? 'bg-lockfield-submit text-white shadow-lockfield-submit'
          : 'text-text3/60'
      )}
    >
      {pending ? (
        <span
          aria-hidden
          className="h-4 w-4 animate-spin rounded-full border-2 border-current/25 border-t-current"
        />
      ) : success && armed ? (
        <CheckGlyph size={16} stroke={2} />
      ) : (
        <ArrowRightGlyph size={15} stroke={1.9} />
      )}
    </button>
  )
}
