import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ExtraField } from '@/api/types'
import AddAction from '@/components/elements/AddAction'
import { ACTION_ROW, EDGE_GUTTER } from '@/components/elements/tokens'
import { QrCodeGlyph } from '@/components/Main/icons'
import { wifiCode } from '../../wifi'
import Dialog from './Dialog'

/**
 * "Show QR code", under a Wi-Fi network's fields while reading: the quiet
 * accent verb "Attach file" is, so the item shows nothing heavier than a
 * sentence until it is asked. Nothing while the item names no network.
 */
export default function WifiCode({ fields }: { fields: ExtraField[] }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const code = wifiCode(fields)

  if (!code) return null
  const network = fields.find(field => field.key === 'ssid')?.value ?? ''

  return (
    <div className={EDGE_GUTTER}>
      <AddAction
        label={t('Show QR code')}
        glyph={<QrCodeGlyph />}
        testid="wifi-code-button"
        onClick={() => setOpen(true)}
        className={ACTION_ROW}
      />
      {open && <Dialog network={network} code={code} onClose={() => setOpen(false)} />}
    </div>
  )
}
