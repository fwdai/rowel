import { useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { closeTransfer, showNotice, transferEntries, useVault, type TransferMode } from '@/store'
import { describeError } from '@/api/errors'
import type { Workspace } from '@/api/types'
import { workspaceLabel } from '@/lib/workspace'
import DialogHeader from '@/components/elements/DialogHeader'
import Frame from '@/components/elements/Frame'
import Note from '@/components/elements/Note'
import LockboxOption from './LockboxOption'
import { reportText } from './report'
import { useTransferTargets } from './useTransferTargets'

const TITLE_ID = 'transfer-title'

interface Props {
  mode: TransferMode
  ids: string[]
}

/**
 * Which lockbox the items go to: every one they can, even when that is only
 * one, so a move is never made without the user seeing where to. Picking one
 * starts it; the dialog holds until Rust has written every item, then closes
 * on a notice of what came of them. A refusal of the whole (a lockbox this
 * device has not unlocked) stays in the dialog, for another to be picked.
 */
export default function TransferDialog({ mode, ids }: Props) {
  const { t } = useTranslation()
  const targets = useTransferTargets()
  const single = useVault(state =>
    ids.length === 1 ? state.items.find(entry => entry.id === ids[0])?.title : undefined
  )
  // The lockbox being written to, while it is.
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const close = () => {
    if (!busy) closeTransfer()
  }

  const pick = (target: Workspace) => {
    if (busy) return
    setBusy(target.id)
    setError(null)
    transferEntries(mode, ids, target.id).then(
      report => {
        if (!report) return
        closeTransfer()
        showNotice(reportText(report, mode, workspaceLabel(target, t), t))
      },
      (err: unknown) => {
        setBusy(null)
        setError(describeError(err))
      }
    )
  }

  // The arrows walk the lockboxes as well as Tab does.
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const step = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : 0
    if (step === 0) return
    event.preventDefault()
    const options = Array.from(event.currentTarget.querySelectorAll('button'))
    const from = options.indexOf(document.activeElement as HTMLButtonElement)
    options[(from + step + options.length) % options.length]?.focus()
  }

  const about = (target: Workspace) => {
    if (busy === target.id) return mode === 'move' ? t('Moving…') : t('Copying…')
    return target.itemCount === undefined
      ? undefined
      : t('{{count}} items', { count: target.itemCount })
  }

  return (
    <Frame
      onClose={close}
      labelledBy={TITLE_ID}
      testid="transfer-dialog"
      fit="content"
      className="flex max-h-[80vh] w-dialog flex-col"
      hideClose
    >
      <DialogHeader
        id={TITLE_ID}
        title={mode === 'move' ? t('Move to…') : t('Copy to…')}
        description={single ?? t('{{count}} items', { count: ids.length })}
        onClose={close}
        disabled={busy !== null}
        className="px-5"
      />
      <div
        role="group"
        aria-labelledby={TITLE_ID}
        aria-busy={busy !== null}
        onKeyDown={onKeyDown}
        className="flex min-h-0 flex-col overflow-y-auto p-[5px]"
      >
        {targets.map(target => (
          <LockboxOption
            key={target.id}
            id={target.id}
            label={workspaceLabel(target, t)}
            color={target.color}
            about={about(target)}
            disabled={busy !== null}
            onPick={() => pick(target)}
          />
        ))}
      </div>
      <div className="px-5 pt-1 pb-4">
        {error && (
          <Note tone="bad" testid="transfer-error" className="mb-2">
            {error}
          </Note>
        )}
        <Note>
          {mode === 'move'
            ? t('Moved items leave this lockbox for good, with their files, password history and passkeys.')
            : t('Copies keep their files, password history and passkeys. The originals stay here.')}
        </Note>
      </div>
    </Frame>
  )
}
