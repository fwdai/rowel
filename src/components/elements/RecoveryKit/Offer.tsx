import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { recoveryKitBegin, recoveryKitCancel, type KitDraft } from '@/api/recovery'
import { describeError } from '@/api/errors'
import Button from '../Button'
import Note from '../Note'
import RecoveryKit from '.'

interface Props {
  /** Why the kit is offered now, above the two choices. */
  intro: string
  /** The kit is written. */
  onDone: () => void
  /** Not now: nothing was written, and the session's one kit goes unspent. */
  onSkip: () => void
  /** Full-width buttons, for the first run's column. */
  block?: boolean
}

/**
 * A kit offered where the master password was typed moments before — the
 * first run, a password change, a recovery — so it is begun with nothing typed
 * again: the session holds one kit it may make that way. Skipping is always
 * there, before the code is shown and until it is confirmed, and writes
 * nothing.
 */
export default function Offer({ intro, onDone, onSkip, block }: Props) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState<KitDraft | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false)

  const make = () => {
    setBusy(true)
    setError(null)
    recoveryKitBegin()
      .then(setDraft)
      .catch((err: unknown) => setError(describeError(err)))
      .finally(() => setBusy(false))
  }

  const skip = () => {
    void recoveryKitCancel().catch(() => {})
    onSkip()
  }

  // The code is on screen and not yet confirmed: skipping drops it unwritten,
  // which the first run has no other way to do. Not while a confirmation is
  // with Rust, which may be writing the kit already and cannot be called back.
  if (draft)
    return (
      <div className="flex flex-col gap-5">
        <RecoveryKit draft={draft} onDone={onDone} onConfirming={setConfirming} />
        <div>
          <Button
            block={block}
            variant="pale"
            testid="recovery-kit-skip"
            disabled={confirming}
            onClick={skip}
          >
            {t('Skip for now')}
          </Button>
        </div>
      </div>
    )

  return (
    <div data-testid="recovery-kit-offer" className="flex flex-col gap-4">
      <p className="text-base leading-relaxed text-text2">{intro}</p>
      {error && (
        <Note tone="bad" testid="recovery-kit-offer-error">
          {error}
        </Note>
      )}
      <div className={block ? 'flex flex-col gap-2.5' : 'flex flex-wrap items-center gap-3'}>
        <Button block={block} testid="recovery-kit-make" loading={busy} onClick={make}>
          {t('Make a recovery kit')}
        </Button>
        <Button block={block} variant="pale" testid="recovery-kit-skip" disabled={busy} onClick={skip}>
          {t('Skip for now')}
        </Button>
      </div>
    </div>
  )
}
