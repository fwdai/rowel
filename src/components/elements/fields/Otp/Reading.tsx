import { useTranslation } from 'react-i18next'
import type { TKey } from '@/i18n'
import { cx } from '@/utils/cx'
import { useOtp } from '@/hooks/useOtp'
import { VALUE_LINE } from '../../tokens'
import { useField } from '../context'
import CopyValue from '../CopyValue'
import FieldRow from '../Row'
import Countdown from './Countdown'
import { groupDigits, otpStored } from './secret'

/**
 * The code's row while an entry is read: the current code is the value, with
 * how long it has left as a ring in the rail; the value is the copy control,
 * as every row's is. No row at all while there is no code.
 */
export default function Reading({ name, label }: { name: string; label: TKey }) {
  const { t } = useTranslation()
  const { value } = useField(name)
  const { code, time, period } = useOtp(otpStored(value))

  if (!code) return null

  return (
    <FieldRow label={label} actions={<Countdown code={code} time={time} period={period} />}>
      {id => (
        <CopyValue
          id={id}
          value={code}
          label={`${t(label)} · ${t('Copy')}`}
          testid={`entry-value-${name}`}
          className={cx(
            VALUE_LINE,
            'text-base font-medium tracking-[0.04em] text-text tabular-nums max-md:text-lg'
          )}
        >
          {groupDigits(code)}
        </CopyValue>
      )}
    </FieldRow>
  )
}
