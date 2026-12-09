import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { saveEnvFile } from '@/api/vault'
import { describeError } from '@/api/errors'
import { useCopied } from '@/hooks/useCopied'
import { useDates } from '@/hooks/useDates'
import { isMobile } from '@/lib/platform'
import Button from '../Button'
import Note from '../Note'
import { CheckGlyph, CopyGlyph, DownloadGlyph } from '@/components/Main/icons'
import { sheetText } from './sheetText'

interface Props {
  code: string
  createdAt: number
}

/**
 * Copy and Save under the sheet. Copy goes through the clipboard path every
 * secret takes, so the code is cleared off it when the timeout set in
 * Settings runs out. Save writes the sheet as a text file through the save
 * dialog an `.env` is saved with — owner-readable only, and a desktop action:
 * a phone's picker cannot be told what permissions to write with. No Print:
 * the webview prints the whole window, not a sheet.
 */
export default function Actions({ code, createdAt }: Props) {
  const { t } = useTranslation()
  const { shortDate } = useDates()
  const { copied, copy } = useCopied()
  const [error, setError] = useState<string | null>(null)

  const save = () => {
    setError(null)
    saveEnvFile(
      `${t('{{appName}} recovery kit')}.txt`,
      sheetText(t, code, shortDate(createdAt))
    ).catch((err: unknown) => setError(describeError(err)))
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="ghost" testid="recovery-kit-copy" onClick={() => copy(code, { stay: true })}>
          {copied ? <CheckGlyph size={14} /> : <CopyGlyph size={14} />}
          {copied ? t('Copied') : t('Copy')}
        </Button>
        {!isMobile && (
          <Button variant="ghost" testid="recovery-kit-save" onClick={save}>
            <DownloadGlyph size={14} />
            {t('Save as text file…')}
          </Button>
        )}
      </div>
      {error && (
        <Note tone="bad" testid="recovery-kit-save-error">
          {error}
        </Note>
      )}
    </div>
  )
}
