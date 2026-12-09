import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { useApp } from '@/store'
import Masterpass from '@/components/elements/Masterpass'
import Mascot from '@/components/elements/Mascot'
import Eyebrow from '@/components/elements/Eyebrow'
import { useUnlock } from '@/components/Auth/useUnlock'
import RetryUnlock from '@/components/Auth/RetryUnlock'
import Footer from '../Footer'
import { enterQuick, setUnlocking, useQuick } from '../store'

/**
 * The quick window over a locked vault: the lock screen's mascot, status line
 * and passphrase card, at the window's size. Biometrics are asked for the
 * moment it is put up when they would be offered — the shortcut was the ask —
 * and the card is there for when they are dismissed or not set up. Never
 * before it is up: this is mounted in a hidden window at the app's launch, and
 * again when the vault locks behind a window that was put away.
 */
export default function Unlock() {
  const { t } = useTranslation()
  const gate = useApp(state => state.status?.biometric)
  const { mascot, eyebrow, field, submit, retry, biometric, reentry, change } =
    useUnlock(enterQuick)
  const up = useQuick(state => state.up)
  const offered = !!gate?.available && !reentry
  const busy = field.pending || field.success

  // While an unlock is out, a biometric prompt may hold focus over the window:
  // losing it then is not the user leaving (`useQuickWindow`).
  useEffect(() => setUnlocking(busy), [busy])
  useEffect(() => () => setUnlocking(false), [])

  const asked = useRef(false)
  useEffect(() => {
    if (!up || !offered || asked.current) return
    asked.current = true
    biometric()
  }, [up, offered, biometric])

  return (
    <>
      <div
        className="flex min-h-0 flex-1 flex-col items-center justify-center px-10"
        data-testid="quick-unlock"
      >
        <Mascot state={mascot.state} gaze={mascot.gaze} size={64} />
        <div className="mt-6">
          <Eyebrow tone={eyebrow.tone} busy={eyebrow.busy} testid={eyebrow.testid}>
            {eyebrow.text}
          </Eyebrow>
        </div>
        <div className="mt-4 w-full max-w-[384px]">
          <Masterpass
            key={field.vault}
            submit
            biometric={offered}
            biometry={gate?.type}
            testid="quick-unlock-input"
            refocus
            placeholder={field.placeholder}
            invalid={field.invalid}
            success={field.success}
            pending={field.pending}
            disabled={field.disabled}
            onChange={change}
            onEnter={submit}
            onBiometric={biometric}
          />
          <RetryUnlock onRetry={retry} disabled={field.disabled} />
        </div>
      </div>
      <Footer hints={[{ keys: 'esc', label: t('Close') }]} />
    </>
  )
}
