import { useTranslation } from 'react-i18next'
import type { Entry, EntryType } from '@/api/types'
import Button from '@/components/elements/Button'
import { CheckGlyph } from '../../../icons'
import { usePrimaryAction } from './usePrimaryAction'

interface Props {
  type: EntryType
  // The decrypted entry, or null while `revealEntry` is still in flight.
  revealed: Entry | null
  settling?: boolean
}

// The header's per-type copy action, which ⏎ presses too.
export default function PrimaryButton({ type, revealed, settling }: Props) {
  const { t } = useTranslation()
  const { label, secret, copied, copy } = usePrimaryAction(type, revealed, !settling)

  return (
    <Button size="md" kbd="⏎" disabled={!secret} onClick={copy} testid="primary-action-button">
      {copied ? (
        <>
          <CheckGlyph />
          {t('Copied')}
        </>
      ) : (
        t(label)
      )}
    </Button>
  )
}
