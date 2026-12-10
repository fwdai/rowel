import type { TKey } from '@/i18n'
import { useField } from '../context'
import Editor from './Editor'
import Reading from './Reading'

/**
 * The one-time code, in both modes, as a row under the password — the way
 * Passwords and 1Password list a verification code with the credentials
 * rather than in a widget of its own.
 *
 * Reading, the current code is the value, with how long it has left as a ring
 * in the rail (`Reading`). Editing, the row is the secret's own box, like
 * every other field's, which also reads the secret off a QR code (`Editor`);
 * once the secret parses the same ring appears in the rail, ticking, as the
 * one proof that it actually works.
 */
export default function OtpField({
  name = 'otp',
  label = 'One-time code'
}: {
  name?: string
  label?: TKey
}) {
  const { editing } = useField(name)
  return editing ? <Editor name={name} label={label} /> : <Reading name={name} label={label} />
}
