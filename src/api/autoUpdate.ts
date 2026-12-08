import { relaunch } from '@tauri-apps/plugin-process'
import { check } from '@tauri-apps/plugin-updater'
import { isMobile } from '@/lib/platform'
import { isPortable } from '@/lib/portable'

// A check asks the release endpoint whether a newer signed version exists.
// What happens to one it finds is the caller's to say: installed, it is
// downloaded and staged, and a restart applies it; otherwise it is only
// reported, and nothing is downloaded.

export type UpdateCheckResult =
  // Found and left where it is: nothing was downloaded.
  | { kind: 'available'; version: string; notes: string | null }
  // Downloaded and staged: the next launch runs it.
  | { kind: 'staged'; version: string; notes: string | null }
  | { kind: 'uptodate' }
  // No check was made and none can be: this build has no updater to ask.
  | { kind: 'unsupported' }
  | { kind: 'error'; message: string }

// Checks once and, if a newer release exists, either downloads + stages it or
// reports it. `install` is asked once the endpoint has answered rather than
// before the request goes out, so a preference switched off while the check
// was in flight is the one that decides. A portable copy is never asked: the
// updater installs by running the installer, which would put the app on the
// machine the copy is only visiting, so there a release is only ever reported.
// Never throws — offline / endpoint down / bad manifest all come back as
// `error`.
export const checkForUpdate = async (install: () => boolean): Promise<UpdateCheckResult> => {
  // The App Store ships mobile updates; the updater plugin isn't even linked
  // there. Not `uptodate` — no version was queried, so claiming the app is
  // current would be a guess dressed up as an answer.
  if (isMobile) return { kind: 'unsupported' }

  try {
    const update = await check()
    if (!update) return { kind: 'uptodate' }

    const found = { version: update.version, notes: update.body?.trim() || null }
    if (isPortable || !install()) {
      // The handle is not kept: installing later checks again, so what is
      // installed is the newest release at that moment.
      await update.close().catch(() => {})
      return { kind: 'available', ...found }
    }

    await update.downloadAndInstall()
    return { kind: 'staged', ...found }
  } catch (err) {
    return { kind: 'error', message: String(err) }
  }
}

// Relaunches the app to apply a previously-staged update.
export const restartForUpdate = (): Promise<void> => relaunch()
