import type { ClipboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import type { TKey } from '@/i18n'
import { cx } from '@/utils/cx'
import { isMobile } from '@/lib/platform'
import { useOtp } from '@/hooks/useOtp'
import { useField } from '../context'
import Field from '../Field'
import Countdown from './Countdown'
import ScanButton from './ScanButton'
import { otpSecret, otpStored } from './secret'
import { useQrDrop } from './useQrDrop'
import { useQrScan } from './useQrScan'

/**
 * The code's row while a login is edited: the secret's own box, which takes a
 * seed or a link typed or pasted, and on desktop a pasted screenshot of the
 * QR code too; a control that reads the QR code from a picture; and, on
 * desktop, the whole window as a drop target for one (`useQrDrop`), the row
 * lighting up while a picture is held over it. Once the secret parses, the
 * countdown ticks in the rail as the proof it works.
 */
export default function Editor({ name, label }: { name: string; label: TKey }) {
  const { t } = useTranslation()
  const { value } = useField(name)
  const { code, time, period } = useOtp(otpStored(value))
  const scan = useQrScan(name)
  const over = useQrDrop(path => void scan.fromPath(path))

  // Text pastes as text. A paste with none is a picture — a screenshot of the
  // code — which Rust takes off the clipboard itself.
  const paste = (event: ClipboardEvent<HTMLInputElement>) => {
    if (event.clipboardData.getData('text/plain')) return
    event.preventDefault()
    void scan.fromClipboard()
  }

  const status = scan.reading
    ? t('Reading the image…')
    : over
      ? t('Drop to read the QR code')
      : null

  return (
    <div
      data-testid="otp-qr-drop"
      data-over={over || undefined}
      className={cx('rounded-lg transition-colors', over && 'bg-accent-soft')}
    >
      <Field
        name={name}
        label={label}
        placeholder={isMobile ? t('Paste secret or link') : t('Paste secret, link or QR screenshot')}
        normalize={typed => otpStored(typed) || typed.trim()}
        check={typed => (otpSecret(typed) ? '' : t('Not a one-time-password secret'))}
        onPaste={isMobile ? undefined : paste}
        actions={
          <>
            <ScanButton
              disabled={scan.reading}
              onPath={path => void scan.fromPath(path)}
              onFile={file => void scan.fromFile(file)}
            />
            {code && <Countdown code={code} time={time} period={period} />}
          </>
        }
        below={
          status ? (
            <span role="status" data-testid="otp-qr-status" className="text-base text-text2">
              {status}
            </span>
          ) : scan.problem ? (
            <span role="alert" data-testid="otp-qr-error" className="text-base text-bad">
              {t(scan.problem)}
            </span>
          ) : undefined
        }
      />
    </div>
  )
}
