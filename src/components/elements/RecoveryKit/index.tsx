import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { KitDraft } from '@/api/recovery'
import Button from '../Button'
import CodeSheet from './CodeSheet'
import Actions from './Actions'
import ConfirmGroup from './ConfirmGroup'
import { explanation } from './sheetText'

interface Props {
  /** The code Rust holds, waiting for one of its groups typed back. */
  draft: KitDraft
  /** The kit is written into every lockbox. */
  onDone: () => void
  /**
   * The typed group is with Rust, which may be writing the kit: from here the
   * host can no longer back out of it.
   */
  onConfirming?: (confirming: boolean) => void
}

/**
 * Showing a new recovery code and confirming it was written down: the one
 * view every way to a kit ends in — Settings, a replace, after a password
 * change or a recovery, the first run. The code first, with what it is and
 * how to keep it, and the ways to take it away; then one group of it typed
 * back, which is what writes the kit. Backing out of the whole thing is the
 * host's (its Close, its Skip), and writes nothing.
 */
export default function RecoveryKit({ draft, onDone, onConfirming }: Props) {
  const { t } = useTranslation()
  const [step, setStep] = useState<'show' | 'confirm'>('show')

  if (step === 'confirm')
    return (
      <div data-testid="recovery-kit" className="flex flex-col gap-5">
        <CodeSheet code={hidden(draft.code)} createdAt={draft.createdAt} marked={draft.group} />
        <ConfirmGroup
          group={draft.group}
          onConfirmed={onDone}
          onBack={() => setStep('show')}
          onBusy={onConfirming}
        />
      </div>
    )

  return (
    <div data-testid="recovery-kit" className="flex flex-col gap-5">
      <CodeSheet code={draft.code} createdAt={draft.createdAt} />
      <ul className="flex list-disc flex-col gap-1 pl-5 text-base text-text2">
        {explanation(t).map(line => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      <Actions code={draft.code} createdAt={draft.createdAt} />
      <div>
        <Button testid="recovery-kit-written" onClick={() => setStep('confirm')}>
          {t('I’ve written it down')}
        </Button>
      </div>
    </div>
  )
}

// The code with every character masked, keeping its shape: the confirm step
// shows where the asked-for group sits without showing the group.
const hidden = (code: string) => code.replace(/[^-]/g, '•')
