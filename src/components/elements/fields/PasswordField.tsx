import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { openGenerator, takeGenerator, useVault } from '@/store'
import type { TKey } from '@/i18n'
import { useDates } from '@/hooks/useDates'
import { relativeDuration, toTime, type Dates } from '@/utils/time'
import { RefreshGlyph } from '../../Main/icons'
import IconButton from '../IconButton'
import StrengthBar from '../StrengthBar'
import Field from './Field'
import PasswordHistory from './PasswordHistory'
import FieldRow from './Row'
import { useField, useFields } from './context'
import { META } from '../tokens'

// How long this password has been in place. `now` reads as "just now" rather
// than "changed now ago", and past a week — where the duration runs out — the
// date goes in a sentence of its own rather than "changed 05/06/2026 ago".
const rotationStamp = (
  t: TFunction,
  { shortDate }: Dates,
  iso?: string | string[]
): string => {
  if (typeof iso !== 'string') return ''
  const at = toTime(iso)
  if (at === null) return ''
  const ago = relativeDuration(iso)
  if (ago === 'now') return t('Changed just now')
  if (ago) return t('Changed {{ago}} ago', { ago })
  return t('Changed on {{date}}', { date: shortDate(at) })
}

export default function PasswordField({
  name = 'password',
  label = 'Password',
  required
}: {
  name?: string
  label?: TKey
  required?: boolean
}) {
  const { t } = useTranslation()
  const { entry } = useFields()
  const { value, set, editing } = useField(name)
  const stamp = rotationStamp(t, useDates(), entry.password_updated_at)

  // An editor opened by the read view's "Generate new password" comes up with
  // the generator over this row: opened here, once there is a draft for the
  // value to land in, by the same call the row's own button makes.
  const asked = useVault(state => state.generatorAsked) && editing
  useEffect(() => {
    if (asked && takeGenerator()) openGenerator(set)
  }, [asked, set])

  // Reading only: the editor is about the password being set, not the old ones.
  // The stamp is a sentence about the password, not a label for one — and,
  // once there are previous ones, the way in to them.
  const id = !editing ? entry.id : undefined
  const previous = id ? entry.passwordHistory : undefined
  const historyOf = (toggleId?: string) =>
    id && previous?.length ? (
      <PasswordHistory id={id} history={previous} stamp={stamp} toggleId={toggleId} />
    ) : null

  // A cleared password still has the ones before it, so the row outlives its
  // value: nothing to show, reveal or copy, only the way in to the history —
  // which is then the row's value, and what its label points at.
  if (!editing && !value && previous?.length)
    return <FieldRow label={label}>{historyOf}</FieldRow>

  const history = historyOf()

  return (
    <Field
      name={name}
      label={label}
      required={required}
      secure
      big
      maxLength={100}
      placeholder="••••••••"
      actions={
        editing ? (
          <IconButton
            title={t('Generate')}
            testid="generate-password-link"
            onClick={() => openGenerator(set)}
          >
            <RefreshGlyph />
          </IconButton>
        ) : undefined
      }
      below={
        (value || stamp) && (
          <>
            <StrengthBar password={value} />
            {/* On the phone the stamp shares the meter's line and truncates
                rather than wrapping under it: a zero flex basis is what keeps
                a long one from breaking the line, and the grow is what gives
                it the rest of the line to fill. */}
            {history ??
              (stamp && (
                <span
                  className={`${META} max-md:min-w-0 max-md:flex-1 max-md:basis-0 max-md:truncate max-md:text-right`}
                >
                  {stamp}
                </span>
              ))}
          </>
        )
      }
    />
  )
}
