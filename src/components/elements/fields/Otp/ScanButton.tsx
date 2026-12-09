import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { isMobile } from '@/lib/platform'
import { pickFileToRead } from '@/services/pickers'
import { QrGlyph } from '../../../Main/icons'
import IconButton from '../../IconButton'
import SourceSheet from '../../SourceSheet'

interface Props {
  disabled: boolean
  /** An image picked from the dialog, granted to be read as one. */
  onPath: (path: string) => void
  /** A photo the phone's camera just took. */
  onFile: (file: File) => void
}

/**
 * The row's "Scan QR code" control. On desktop it opens the image dialog
 * straight away; a screenshot is as often pasted or dropped on the row. A
 * phone first asks where the picture comes from (`SourceSheet`), as the card
 * scanner and attachments do: the camera, the photo library or Files.
 */
export default function ScanButton({ disabled, onPath, onFile }: Props) {
  const { t } = useTranslation()
  const [asking, setAsking] = useState(false)

  const pick = async (browse: boolean) => {
    const path = await pickFileToRead('image', t('Images'), browse)
    if (path === null) return
    setAsking(false)
    onPath(path)
  }

  return (
    <>
      <IconButton
        title={t('Scan QR code')}
        testid="otp-scan"
        disabled={disabled}
        onClick={() => (isMobile ? setAsking(true) : void pick(false))}
      >
        <QrGlyph />
      </IconButton>
      {asking && (
        <SourceSheet
          testid="otp-qr-source"
          title={t('Scan QR code')}
          description={t(
            'Take a photo of the QR code or choose a screenshot of it. It is read on this device.'
          )}
          onClose={() => setAsking(false)}
          onCapture={file => {
            setAsking(false)
            onFile(file)
          }}
          onLibrary={() => void pick(false)}
          onBrowse={() => void pick(true)}
        />
      )}
    </>
  )
}
