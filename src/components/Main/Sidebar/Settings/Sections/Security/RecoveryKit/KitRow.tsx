import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { recoveryKitRemove, recoveryKitReplace, type KitRekeyed } from '@/api/recovery'
import { refreshApp, showRecoveryKit } from '@/store'
import { useDates } from '@/hooks/useDates'
import Button from '@/components/elements/Button'
import SettingsRow from '@/components/elements/SettingsRow'
import { ShieldGlyph } from '@/components/Main/icons'
import PasswordProof from './PasswordProof'

type Action = 'replace' | 'remove'

/**
 * A kit: when it was made, and the two ways to end it. Both re-key every
 * lockbox under the same password, which is what stops the old code opening
 * anything; a replace then shows the new one.
 */
interface Props {
  createdAt: number | null
  /** A replace or a remove is done: whether it left any lockbox as it was. */
  onSettled: (unchanged: boolean) => void
}

export default function KitRow({ createdAt, onSettled }: Props) {
  const { t } = useTranslation()
  const { shortDate } = useDates()
  const [action, setAction] = useState<Action | null>(null)

  const settled = (result: KitRekeyed) => {
    setAction(null)
    onSettled(result.unchanged.length > 0)
    void refreshApp()
  }

  const replace = (password: string) =>
    recoveryKitReplace(password).then(result => {
      settled(result)
      if (result.kit) showRecoveryKit(result.kit, result.unchanged)
    })

  const remove = (password: string) => recoveryKitRemove(password).then(settled)

  const toggle = (next: Action) => (
    <Button
      variant={next === 'remove' ? 'pale-danger' : 'pale'}
      size="md"
      expanded={action === next}
      testid={`settings-recovery-kit-${next}-toggle`}
      onClick={() => setAction(action === next ? null : next)}
    >
      {action === next ? t('Cancel') : next === 'replace' ? t('Replace…') : t('Remove…')}
    </Button>
  )

  return (
    <SettingsRow
      label={t('Recovery kit')}
      description={createdAt ? t('Created {{date}}', { date: shortDate(createdAt) }) : undefined}
      icon={<ShieldGlyph size={16} />}
      iconActive
      testid="settings-recovery-kit"
      control={
        <div className="flex gap-2">
          {toggle('replace')}
          {toggle('remove')}
        </div>
      }
    >
      {action && (
        <div className="grid animate-unfold">
          <div className="min-h-0 overflow-hidden">
            <PasswordProof
              key={action}
              consequence={t(
                'The old code stops working. Your other devices will ask for your master password once.'
              )}
              submitLabel={action === 'replace' ? t('Replace kit') : t('Remove kit')}
              danger={action === 'remove'}
              onSubmit={action === 'replace' ? replace : remove}
              testid={`settings-recovery-kit-${action}`}
            />
          </div>
        </div>
      )}
    </SettingsRow>
  )
}
