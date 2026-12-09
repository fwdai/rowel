import { useTranslation } from 'react-i18next'
import type { ExtraField } from '@/api/types'
import { useDates } from '@/hooks/useDates'
import { cx } from '@/utils/cx'
import Mask from '../../../Mask'
import CopyValue from '../../CopyValue'
import type { FieldType } from '../types'
import { blockInk, ink } from './ink'

interface Props {
  field: ExtraField
  type: FieldType
  index: number
  masked: boolean
  /** Several lines: a multiline value, or a revealed secret its template wraps. */
  block: boolean
}

/**
 * A custom field's value while reading: the copy control every value is, with
 * a date in the user's pattern and a value of several lines wrapped rather
 * than cut to one. A concealed value reads like a secure Field: dots until the
 * eye is pressed, a press on them copying the real value.
 */
export default function Reader({ field, type, index, masked, block }: Props) {
  const { t } = useTranslation()
  const { formatDate } = useDates()
  const shown = type === 'date' ? formatDate(field.value) : field.value

  return (
    <CopyValue
      value={shown}
      label={`${field.label} · ${t('Copy')}`}
      testid={`entry-extra-value-${index}`}
      className={cx(
        block && !masked ? blockInk(false) : ink(masked),
        masked ? 'text-text2 max-md:text-text' : 'text-text'
      )}
    >
      {masked ? <Mask /> : shown}
    </CopyValue>
  )
}
