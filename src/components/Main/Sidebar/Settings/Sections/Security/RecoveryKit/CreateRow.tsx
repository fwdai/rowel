import { useTranslation } from 'react-i18next'
import { recoveryKitBegin } from '@/api/recovery'
import { showRecoveryKit } from '@/store'
import { ShieldGlyph } from '@/components/Main/icons'
import ExpandableRow from '../../ExpandableRow'
import PasswordProof from './PasswordProof'

/** No kit yet: the password, then the code in the kit dialog. */
export default function CreateRow() {
  const { t } = useTranslation()

  const begin = (password: string) => recoveryKitBegin(password).then(draft => showRecoveryKit(draft))

  return (
    <ExpandableRow
      label={t('Recovery kit')}
      description={t('A code that opens your vault if you forget your master password.')}
      icon={<ShieldGlyph size={16} />}
      action={t('Create recovery kit')}
      testid="settings-recovery-kit-create"
    >
      <PasswordProof
        submitLabel={t('Continue')}
        onSubmit={begin}
        testid="settings-recovery-kit-create"
      />
    </ExpandableRow>
  )
}
