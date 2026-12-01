import { useTranslation } from 'react-i18next'
import type { BiometryType } from '@/api/types'
import { biometryLabel } from '@/lib/biometry'
import { isMobile } from '@/lib/platform'
import BiometryGlyph from '../BiometryGlyph'
import IconButton from '../IconButton'
import Tooltip from '../Tooltip'

interface Props {
  biometry: BiometryType
  enter: boolean
  onClick?: () => void
}

// Biometrics in the card's end slot: the glyph in the macOS Touch ID rose,
// on a button a size up from the reveal tier. Which glyph and name — Touch ID
// or Face ID — is `lib/biometry`'s call, from what the device reports.
export default function Biometric({ biometry, enter, onClick }: Props) {
  const { t } = useTranslation()
  const label = t(biometryLabel(biometry))

  const button = (
    <IconButton label={label} size={36} className="pointer-events-auto" onClick={onClick}>
      {/* Child span so the rose survives IconButton's hover ink. */}
      <span className="text-touchid">
        <BiometryGlyph type={biometry} size={22} />
      </span>
    </IconButton>
  )

  if (isMobile) return button
  return (
    <Tooltip
      content={
        <span className="flex items-center gap-2">
          {label}
          {enter && <span className="opacity-60">⏎</span>}
        </span>
      }
    >
      {button}
    </Tooltip>
  )
}
