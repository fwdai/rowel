import { useId, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { changeMasterPassword } from '@/api/auth'
import { describeError } from '@/api/errors'
import { offerRecoveryKit, refreshApp, useApp } from '@/store'
import type { TKey } from '@/i18n'
import { useMasterPasswordRule } from '@/hooks/useMasterPasswordRule'
import { cx } from '@/utils/cx'
import Button from '@/components/elements/Button'
import Field from '@/components/elements/Field'
import IconButton from '@/components/elements/IconButton'
import Note from '@/components/elements/Note'
import PasswordStrength from '@/components/elements/PasswordStrength'
import { inputClass } from '@/components/elements/formStyles'
import { verbatimInput } from '@/components/elements/inputProps'
import { EyeGlyph, EyeOffGlyph, KeyGlyph } from '@/components/Main/icons'
import ExpandableRow from '../ExpandableRow'

type Name = 'current_password' | 'new_password' | 'new_password_repeat'

export default function MasterPasswordRow() {
  const { t } = useTranslation()
  const id = useId()
  const [values, setValues] = useState<Partial<Record<Name, string>>>({})
  const [shown, setShown] = useState(false)
  const [processing, setProcessing] = useState(false)
  const [success, setSuccess] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const kit = useApp(state => state.status?.recoveryKit.state === 'kit')

  const current = values.current_password ?? ''
  const next = values.new_password ?? ''
  // What the rule found wrong with the new password, said on its strength
  // line as the first run says it.
  const rule = useMasterPasswordRule(next)
  const repeat = values.new_password_repeat ?? ''
  const mismatch = !!repeat && next !== repeat
  const disabled = !current || !next || !repeat || mismatch

  // Inert while a change is pending: what is checked and sent is what was in
  // the fields at the click, and it has to still be what they show when the
  // change lands and they are cleared.
  const input = (name: Name, type = 'password', className?: string) => (
    <input
      id={`${id}-${name}`}
      type={type}
      name={name}
      {...verbatimInput}
      className={cx(inputClass, 'disabled:opacity-60', className)}
      value={values[name] ?? ''}
      disabled={processing}
      onChange={e => setValues({ ...values, [name]: e.target.value })}
    />
  )

  const field = (name: Name, label: TKey, control: ReactNode) => (
    <Field id={`${id}-${name}`} label={t(label)}>
      {control}
    </Field>
  )

  // The new password is held to the first run's rule before anything is sent,
  // so a weak one costs no attempt against the current password's backoff.
  const onSubmit = async () => {
    if (disabled || processing) return
    setProcessing(true)
    setError(null)
    setSuccess(null)
    if (await rule.check()) return setProcessing(false)
    changeMasterPassword(current, next)
      .then(unchanged => {
        setValues({})
        // The change ended the kit, and the session may make the next one
        // without the password typed again: it is offered straight away.
        if (kit) offerRecoveryKit('changed', unchanged ?? [])
        void refreshApp()
        // The change reaches every workspace that shares the password, so the
        // ones it did not reach are the news: a workspace with a password of
        // its own keeps it, and so does one whose own re-key failed.
        setSuccess(
          unchanged?.length
            ? t('Password changed. Some lockboxes on this device kept their own password.')
            : t('Password changed')
        )
      })
      .catch((err: unknown) => setError(describeError(err)))
      .finally(() => setProcessing(false))
  }

  return (
    <ExpandableRow
      label={t('Master password')}
      description={t(
        'Every lockbox on this device that shares this password changes with it'
      )}
      icon={<KeyGlyph size={16} />}
      action={t('Change…')}
      testid="settings-master-password-row"
    >
      <div className="flex max-w-sm flex-col gap-3">
        {kit && (
          <Note testid="change-password-kit-note">
            {t(
              'Your recovery kit stops working when the password changes. You can make a new one right after.'
            )}
          </Note>
        )}
        {field('current_password', 'Current password', input('current_password'))}
        {field(
          'new_password',
          'New password',
          <>
            <div className="relative">
              {input('new_password', shown ? 'text' : 'password', 'pr-10')}
              <div className="absolute top-1/2 right-1 -translate-y-1/2">
                <IconButton
                  label={shown ? t('Hide') : t('Show')}
                  active={shown}
                  onClick={() => setShown(!shown)}
                >
                  {shown ? <EyeOffGlyph /> : <EyeGlyph />}
                </IconButton>
              </div>
            </div>
            <PasswordStrength password={next} error={rule.problem} />
          </>
        )}
        {field(
          'new_password_repeat',
          'Repeat new password',
          <>
            {input('new_password_repeat')}
            {mismatch && <Note tone="bad">{t("Passwords don't match yet.")}</Note>}
          </>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <Button
            testid="change-password-submit"
            onClick={() => void onSubmit()}
            disabled={disabled}
            loading={processing}
          >
            {t('Update')}
          </Button>
          {error && (
            <Note tone="bad" testid="change-password-error">
              {error}
            </Note>
          )}
          {success && (
            <Note tone="good" testid="change-password-success">
              {success}
            </Note>
          )}
        </div>
      </div>
    </ExpandableRow>
  )
}
