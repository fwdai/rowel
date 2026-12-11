import type { UnlistenFn } from '@tauri-apps/api/event'
import { on, EVENTS } from '@/api/events'
import {
  setSyncStatus,
  setupAccountPending,
  setupAccountProbed,
  setupAccountFailed,
  setupAccountReset,
  setRemoteVaults,
  clearSession,
  refreshApp,
  showLockScreen,
  fileOpened,
  setExchange,
  syncExchange,
  lockHeard,
  setOsLockStatus,
  setNearbyStatus,
  enterMain,
  useApp
} from './app'
import { MAIN_WINDOW } from '@/lib/windows'
import { osLockStatus } from '@/api/app'
import { nearbyStatus } from '@/api/nearby'
import { setEntries, loadArchive } from './vault'
import { dropOtherLockboxes } from './across'
import {
  useUi,
  showNotice,
  askBrowser,
  askPasskey,
  askGrant,
  closeGrantAsk,
  browserClientsChanged,
  agentsChanged,
  openItem
} from './ui'
import { orgChanged, orgConnectReported } from './org'
import { t } from '@/i18n'
import { providerName } from '@/api/provider'
import { syncProvider } from '@/api/sync'

// A merge can add or drop tombstones as readily as live entries, but the Archive
// only loads on entering the view — so an open Archive would sit stale until the
// user navigated away and back. Anywhere else there is nothing on screen to
// correct, and the next visit refetches anyway.
const refreshOpenArchive = () => {
  if (useUi.getState().view === 'archive') void loadArchive()
}

/**
 * A vault from the account arrived as a workspace on its own (the password
 * that opened this vault opened it too). The workspace list lives on the launch
 * probe's answer, so it is re-probed; the user is told in passing, since
 * nothing on screen changed.
 */
export const workspaceAdded = (name: string) => {
  void refreshApp()
  // The open workspace's account is the one autojoin read it from.
  const provider = syncProvider(useApp.getState().sync) ?? 'googleDrive'
  showNotice(
    provider === 'folder'
      ? t('Added “{{name}}” from your sync folder', { name })
      : t('Added “{{name}}” from your {{provider}} account', {
          name,
          provider: providerName(provider)
        })
  )
}

// Wires backend events to store actions. Returns a cleanup function.
export const subscribeToEvents = (): (() => void) => {
  const pending: Promise<UnlistenFn>[] = [
    on(EVENTS.syncStatus, setSyncStatus),
    // A merge brought in entries from another device: refresh the list, which
    // re-audits whatever the merge changed (see `setEntries`).
    on(EVENTS.vaultMerged, payload => {
      setEntries(payload.entries)
      refreshOpenArchive()
    }),
    // The same for a lockbox that is not open, whose rows the page holds only
    // for search: they are let go of, and a search still open reads them again.
    on(EVENTS.workspacesItems, () => dropOtherLockboxes()),
    // The first run's own consent flow: the same pending/result/error trio as
    // sync, against an account there is no vault behind yet.
    on(EVENTS.setupAccountPending, () => setupAccountPending()),
    on(EVENTS.setupAccountProbed, payload => setupAccountProbed(payload.files)),
    on(EVENTS.setupAccountError, payload => setupAccountFailed(payload.error)),
    on(EVENTS.setupAccountCancelled, setupAccountReset),
    on(EVENTS.workspacesRemote, payload => setRemoteVaults(payload.files)),
    on(EVENTS.workspacesAdded, payload => workspaceAdded(payload.name)),
    // This workspace was renamed on another device. The probe is what carries
    // names, so re-reading it is the whole reaction — as it is after a rename
    // made here (`RenameRow`).
    on(EVENTS.workspacesRenamed, () => void refreshApp()),
    on(EVENTS.recoveryChanged, () => void refreshApp()),
    // The one reaction to a lock, whoever asked for it: the lock command, the
    // inactivity autolock, the tray, a workspace switch. Every one of them ends
    // in `session::lock` on the Rust side, so none of them has to hand-roll
    // this — and none of them can forget half of it.
    on(EVENTS.vaultLocked, ({ epoch }) => {
      lockHeard(epoch)
      clearSession()
      void showLockScreen()
    }),
    // The vault was opened from the quick window: this lock screen has nothing
    // left to ask, so it enters the same session. An unlock asked for here
    // enters through its own answer (`useUnlock`).
    on(EVENTS.vaultUnlocked, ({ window, ...unlocked }) => {
      if (window !== MAIN_WINDOW && useApp.getState().flow === 'auth') void enterMain(unlocked)
    }),
    // "Open in Rowel" from the quick window, which brought this one forward.
    on(EVENTS.quickOpen, ({ id }) => {
      if (useApp.getState().flow === 'main') openItem(id)
    }),
    // A backup double-clicked while the app is up. The one opened *with* the
    // app is collected separately, once this is listening (see `App.tsx`).
    on(EVENTS.fileOpened, payload => fileOpened(payload.path)),
    // What Rust holds of another app's data, whenever that changes: a transfer
    // handed over while the app is up, on a phone that can take one, or the
    // held one imported or let go of. One that launched the app got there
    // before this listened, so it is asked after here.
    on(EVENTS.exchangeHeld, setExchange).then(unlisten => {
      void syncExchange()
      return unlisten
    }),
    // An extension asking to be let in; the dialog in `Main` answers it.
    on(EVENTS.browserAssociate, askBrowser),
    // A page's passkey ceremony, through that extension; `Main` answers it too.
    on(EVENTS.browserPasskey, askPasskey),
    // One let in: Settings › Browser extension re-reads its list.
    on(EVENTS.browserClients, () => browserClientsChanged()),
    // An agent asking to use a login, through that extension; `Main` answers it.
    on(EVENTS.agentGrant, askGrant),
    // That ask refused behind the dialog's back (a switch went off): close it.
    on(EVENTS.agentGrantClosed, payload => closeGrantAsk(payload.id)),
    // A rule or a grant came or went: Settings › Browser & agents re-reads.
    on(EVENTS.agentsChanged, () => agentsChanged()),
    on(EVENTS.orgConnect, orgConnectReported),
    on(EVENTS.orgChanged, () => orgChanged()),
    // Asked once listening, for a change reported before this subscribed.
    on(EVENTS.oslockStatus, setOsLockStatus).then(unlisten => {
      osLockStatus()
        .then(setOsLockStatus)
        .catch(() => {})
      return unlisten
    }),
    // The same, for nearby sync: a failed read leaves it unknown, which draws
    // nothing until the next event says otherwise.
    on(EVENTS.nearbyStatus, setNearbyStatus).then(unlisten => {
      nearbyStatus()
        .then(setNearbyStatus)
        .catch(() => {})
      return unlisten
    })
  ]

  return () => {
    pending.forEach(p => p.then(unlisten => unlisten()).catch(() => {}))
  }
}
