import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { TKey } from '@/i18n'
import { useApp, dismissUpdate, installUpdate } from '@/store'
import { restartForUpdate } from '@/api/autoUpdate'
import { openLink } from '@/api/openLink'
import { isPortable, PORTABLE_DOWNLOAD_URL } from '@/lib/portable'
import Button from './Button'
import { TOAST } from './tokens'
import { DownloadGlyph } from '../Main/icons'

// Bottom-right toast. Prefers the sticky prompt for a newer release — "restart"
// once it is staged, "install" while it is only known of — and otherwise shows
// transient feedback from a manual check. Renders nothing when there is neither.
// A portable copy is updated by unpacking a newer one over it, so there the
// prompt hands the download to the browser instead.
export default function UpdateToast() {
  const { version, notes, staged, status } = useApp(state => state.update)

  if (version) return <FoundToast version={version} notes={notes} staged={staged} />
  if (status) return <StatusToast status={status} />
  return null
}

const shell = `${TOAST} bottom-5 right-5`

interface FoundProps {
  version: string
  notes: string | null
  staged: boolean
}

function FoundToast({ version, notes, staged }: FoundProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)

  const onRestart = async () => {
    setBusy(true)
    try {
      await restartForUpdate()
    } catch {
      // Relaunch shouldn't fail, but if it does don't trap the user — let them
      // dismiss and restart manually later.
      setBusy(false)
    }
  }

  // Whatever the download comes to, the store says it: the toast turns into
  // the restart prompt, or gives way to the failure.
  const onInstall = async () => {
    setBusy(true)
    await installUpdate()
    setBusy(false)
  }

  const onDownload = () => {
    openLink(PORTABLE_DOWNLOAD_URL)
    dismissUpdate()
  }

  return (
    <div className={`${shell} flex gap-3 p-4`} role="alert">
      <DownloadGlyph size={18} className="mt-0.5 flex-none text-accent" />
      <div className="flex flex-col gap-1">
        <strong className="text-base">
          {staged ? t('Update Ready') : t('Update Available')}
        </strong>
        <span className="text-base text-text2">
          {staged
            ? t('Version {{v}} has been downloaded.', { v: version })
            : t('Version {{v}} is available.', { v: version })}
        </span>
        {notes && (
          <p className="mt-1 whitespace-pre-wrap text-base text-text3">{notes}</p>
        )}
        <div className="mt-3 flex gap-2">
          <Button variant="pale" size="md" onClick={busy ? undefined : dismissUpdate}>
            {t('Later')}
          </Button>
          {staged ? (
            <Button size="md" loading={busy} onClick={busy ? undefined : onRestart}>
              {busy ? t('Restarting…') : t('Restart Now')}
            </Button>
          ) : isPortable ? (
            <Button size="md" onClick={onDownload}>
              {t('Download')}
            </Button>
          ) : (
            <Button size="md" loading={busy} onClick={busy ? undefined : onInstall}>
              {busy ? t('Downloading…') : t('Install')}
            </Button>
          )}
        </div>
      </div>
    </div>
  )
}

const STATUS_COPY: Record<'checking' | 'uptodate' | 'error', TKey> = {
  checking: 'Checking for updates…',
  uptodate: "You're up to date.",
  error: 'Update check failed.'
}

function StatusToast({ status }: { status: 'checking' | 'uptodate' | 'error' }) {
  const { t } = useTranslation()
  return (
    <div className={`${shell} px-4 py-3`} role="status">
      <span className="text-base text-text2">{t(STATUS_COPY[status])}</span>
    </div>
  )
}
