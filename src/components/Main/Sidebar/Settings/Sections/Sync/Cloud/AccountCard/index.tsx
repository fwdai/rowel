import { useTranslation } from 'react-i18next'
import {
  useApp,
  restoreWorkspaceFromPending,
  selectActiveWorkspace,
  selectWorkspaces,
  setupAccountSelect,
  switchWorkspaceAccount
} from '@/store'
import { syncProvider } from '@/api/sync'
import { cloudStanding } from '@/lib/syncView'
import { cx } from '@/utils/cx'
import { CARD, HERO_WASH } from '@/components/elements/tokens'
import AccountRestoreForm from '@/components/elements/AccountRestoreForm'
import Header from './Header'
import Stats from './Stats'
import Footer from './Footer'

interface Props {
  // Waiting on the provider: the probe out with the browser, or the account's
  // answer with the backend.
  probing: boolean
  // The account holds only other vaults, and they are offered to restore.
  offered: boolean
  restoring: boolean
}

// The one account this vault syncs through: where it stands, the control that
// moves it on, and — once connected — what it holds and the way out. Drawn from
// the press of a Connect on (`Providers` is the choice before it); one account
// per workspace, so a vault on Drive moves to Dropbox by disconnecting and
// connecting the other. An org lockbox's is its company's server, which came
// with it and is the one place it syncs: the card says so and offers no way
// out, which is removing the lockbox from this device.
export default function AccountCard({ probing, offered, restoring }: Props) {
  const { t } = useTranslation()
  const sync = useApp(state => state.sync)
  const account = useApp(state => state.setupAccount)
  const active = useApp(selectActiveWorkspace)
  const server = useApp(selectWorkspaces).find(workspace => workspace.id === active)?.server

  // A connected vault says whose it is; a connect under way is with whichever
  // provider was pressed.
  const busy = sync.pending || probing || offered
  const provider = syncProvider(sync) ?? (busy ? account.provider : null)

  // The account's standing, in the words the header's pill says it in.
  const lastSynced = t(cloudStanding(sync).label)

  return (
    <div data-testid="settings-drive-row" className={cx(CARD, HERO_WASH)}>
      <Header
        provider={provider}
        server={server}
        probing={probing}
        offered={offered}
        restoring={restoring}
      />

      {offered && (
        <div className="flex flex-col gap-3 px-5 pb-5">
          <p data-testid="settings-drive-found" className="text-sm text-text2">
            {t(
              'Restore it here to sync the same data on this device. The lockbox open now is kept alongside it.'
            )}
          </p>
          <AccountRestoreForm
            files={account.files}
            selectedId={account.selectedId}
            onSelect={setupAccountSelect}
            busy={restoring}
            onRestore={restoreWorkspaceFromPending}
            onSwitchAccount={switchWorkspaceAccount}
          />
        </div>
      )}

      {sync.configured && (
        <>
          <Stats lastSynced={lastSynced} />
          {!server && <Footer />}
        </>
      )}
    </div>
  )
}
