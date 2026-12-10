import { QRCodeSVG } from 'qrcode.react'
import { useTranslation } from 'react-i18next'
import Frame from '@/components/elements/Frame'

const TITLE_ID = 'wifi-code-title'

interface Props {
  /** The network's name, as the item has it. */
  network: string
  /** The join code's text (see `wifiCode`). */
  code: string
  onClose: () => void
}

/**
 * The join code, drawn: dark modules on a white card in both themes, since a
 * camera reads a code by its contrast and some cannot read one inverted. It
 * holds the password in the clear, so it is drawn only while this is open,
 * and closing it — or the vault locking, which takes the screen down — is the
 * end of it.
 *
 * `fit="content"`: a title, a line and a square answer from a phone's bottom
 * edge, as the share dialog does.
 */
export default function Dialog({ network, code, onClose }: Props) {
  const { t } = useTranslation()

  return (
    <Frame
      onClose={onClose}
      labelledBy={TITLE_ID}
      testid="wifi-code-modal"
      fit="content"
      className="flex max-h-[80vh] w-dialog"
    >
      <div className="@container w-full overflow-y-auto">
        <div className="p-7 @max-[500px]:p-5">
          <h2 id={TITLE_ID} className="truncate pr-8 text-lg font-semibold tracking-display">
            {t('Join “{{network}}”', { network })}
          </h2>
          <p className="mt-1.5 text-base text-text2">
            {t('Point a phone’s camera at the code to join this network.')}
          </p>
          <div className="mt-5 flex justify-center">
            <div
              data-testid="wifi-code"
              className="rounded-lg border border-line bg-white p-4 shadow-card"
            >
              <QRCodeSVG
                value={code}
                size={208}
                level="M"
                bgColor="#ffffff"
                fgColor="#000000"
                title={t('QR code to join {{network}}', { network })}
              />
            </div>
          </div>
          <p className="mt-4 text-center text-sm text-text3">
            {t('The code holds the password: anyone who can see it can join.')}
          </p>
        </div>
      </div>
    </Frame>
  )
}
