import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { describeError } from '@/api/errors'
import type { PlaintextFinding } from '@/api/plaintext'
import { bringIntoVault, showNotice } from '@/store'
import Frame from '@/components/elements/Frame'
import Button from '@/components/elements/Button'
import CopyButton from '@/components/elements/CopyButton'
import Note from '@/components/elements/Note'

const TITLE_ID = 'plaintext-move-title'

// A path as a shell reads it: in double quotes when it has a space in it.
const shellPath = (path: string) => (/\s/.test(path) ? `"${path}"` : path)

/**
 * What moving a `.env` does, asked before it is done: the item it becomes,
 * the file as it will read — each variable's placeholder, never its value —
 * and the command that runs an app with the values put back, to copy.
 */
export default function MoveSheet({
  finding,
  onClose
}: {
  finding: PlaintextFinding
  onClose: () => void
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const command = `rowel run --env-file ${shellPath(finding.path)} -- <${t('your command')}>`

  const move = () => {
    setBusy(true)
    setError(null)
    bringIntoVault(finding)
      .then(() => {
        showNotice(t('Moved into {{appName}}'))
        onClose()
      })
      .catch(reason => {
        setError(describeError(reason))
        setBusy(false)
      })
  }

  return (
    <Frame
      onClose={busy ? () => {} : onClose}
      labelledBy={TITLE_ID}
      testid="plaintext-move"
      fit="content"
      className="w-dialog"
    >
      <div className="p-7">
        <h2 id={TITLE_ID} className="text-lg font-semibold tracking-display">
          {t('Move into {{appName}}')}
        </h2>
        <p className="mt-1.5 text-base text-text2">
          {t('The file is kept as the item “{{title}}”, and each value in it becomes a placeholder:', {
            title: finding.title ?? ''
          })}
        </p>
        <pre
          data-testid="plaintext-move-placeholders"
          className="mt-3 overflow-x-auto rounded-sm bg-field px-3 py-2 font-mono text-sm text-text select-text"
        >
          {finding.placeholders.join('\n')}
        </pre>
        <p className="mt-4 text-base text-text2">
          {t('Run your app through rowel to fill them in:')}
        </p>
        <div className="mt-1 flex items-center gap-2">
          <code
            data-testid="plaintext-move-command"
            className="min-w-0 flex-1 font-mono text-sm break-all text-text select-text"
          >
            {command}
          </code>
          <CopyButton value={command} title={t('Copy')} testid="plaintext-move-copy" stay />
        </div>
        {error && (
          <Note tone="bad" testid="plaintext-move-error" className="mt-3">
            {error}
          </Note>
        )}
        <div className="mt-5 flex items-center gap-2">
          <Button size="md" loading={busy} onClick={move} testid="plaintext-move-confirm">
            {t('Move into {{appName}}')}
          </Button>
          <Button variant="pale" size="md" disabled={busy} onClick={onClose} testid="plaintext-move-cancel">
            {t('Cancel')}
          </Button>
        </div>
      </div>
    </Frame>
  )
}
