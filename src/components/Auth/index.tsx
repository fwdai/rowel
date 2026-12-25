import { useState } from 'react'
import Masterpass from '@/components/elements/Masterpass'
import AuthShell from '@/components/elements/AuthShell'
import Eyebrow from '@/components/elements/Eyebrow'
import type { BiometryType } from '@/api/types'
import Brand from './Brand'
import ForgotLink from './ForgotLink'
import Recovery from './Recovery'
import RetryUnlock from './RetryUnlock'
import { useUnlock } from './useUnlock'
import WorkspacePicker from './WorkspacePicker'

interface Props {
  /** Whether biometric unlock is enrolled *and* usable (see `appSlice`). */
  biometric: boolean
  /** Which gate the card's end segment names (see lib/biometry). */
  biometry?: BiometryType
}

// The wide lock screen: the brand (mascot and wordmark), which vault is about
// to open, the status line and the passphrase card, centered in the auth
// ground. Biometrics live inside the card as its end segment — there is a
// keyboard here, so typing is the lead affordance. The phone leads the other
// way round (see LockScreen); both run the same `useUnlock`.
export function Auth({ biometric, biometry = 'touch' }: Props) {
  const { mascot, eyebrow, field, submit, retry, biometric: unlock, reentry, change } = useUnlock()
  const [recovering, setRecovering] = useState(false)

  if (recovering)
    return (
      <AuthShell footer onBack={() => setRecovering(false)}>
        <Brand state="idle" gaze={0} />
        <Recovery onBack={() => setRecovering(false)} />
      </AuthShell>
    )

  return (
    <AuthShell footer>
      <Brand state={mascot.state} gaze={mascot.gaze} />
      <WorkspacePicker className="mb-[26px]" busy={field.pending || field.success} />
      <Eyebrow tone={eyebrow.tone} busy={eyebrow.busy} testid={eyebrow.testid}>
        {eyebrow.text}
      </Eyebrow>
      {/* One field alone on a wide ground: capped so it reads as a card, not a
          bar. */}
      <div className="mx-auto mt-4 max-w-[384px]">
        <Masterpass
          key={field.vault}
          submit
          biometric={biometric && !reentry}
          biometry={biometry}
          testid="unlock-password-input"
          refocus
          placeholder={field.placeholder}
          error={field.error}
          invalid={field.invalid}
          success={field.success}
          pending={field.pending}
          disabled={field.disabled}
          onChange={change}
          onEnter={submit}
          onBiometric={unlock}
        />
        <RetryUnlock onRetry={retry} disabled={field.disabled} />
        {!field.pending && !field.success && <ForgotLink onClick={() => setRecovering(true)} />}
      </div>
    </AuthShell>
  )
}

export default Auth
