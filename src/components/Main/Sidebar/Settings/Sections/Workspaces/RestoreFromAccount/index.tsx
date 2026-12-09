import { useTranslation } from 'react-i18next'
import {
  useApp,
  connectWorkspaceAccount,
  forgetAccount,
  restoreWorkspaceFromPending,
  setupAccountSelect,
  switchWorkspaceAccount,
  typingWebDavSignIn
} from '@/store'
import { providerName } from '@/api/provider'
import { useForgetAccountOnLeave } from '@/hooks/useForgetAccountOnLeave'
import SettingsRow from '@/components/elements/SettingsRow'
import Button from '@/components/elements/Button'
import AccountRestoreForm from '@/components/elements/AccountRestoreForm'
import Note from '@/components/elements/Note'
import ProviderList from '@/components/elements/ProviderList'
import ProviderMark from '@/components/elements/ProviderMark'
import WebDavCard from '@/components/elements/WebDavForm/Card'
import { nothingToRestore, waitingFor } from '@/components/elements/providerCopy'
import { CARD } from '@/components/elements/tokens'
import { CloudGlyph } from '@/components/Main/icons'

// Adding a workspace that already exists somewhere else.
//
// A second device can restore exactly one vault, during onboarding; every other
// vault in the same account was unreachable from it. This is the way in to
// those: the user picks a provider, the account is connected while a vault is
// open here, its tokens are held in memory, and the vault the user picks
// arrives as a workspace of its own — already syncing, since the account is
// sealed under its key on the way.
//
// Everything on screen follows the probe in the store, exactly as the first
// run's account screen does, and for the same reason: the answer arrives as an
// event, so a result that lands while the user is reading simply redraws this.
export default function RestoreFromAccount() {
  const { t } = useTranslation()
  const account = useApp(state => state.setupAccount)
  const name = account.provider && { provider: providerName(account.provider) }

  // Leaving is backing out, as Cancel is.
  useForgetAccountOnLeave()

  const restoring = account.status === 'restoring'

  // The page's title and description say what this is, so the choice of a
  // provider stands alone, as the same choice does under Sync & backup; once
  // one is picked, a card names it in the list's place.
  if (account.status === 'idle')
    return (
      <ProviderList
        testid="workspace-restore"
        listTestid="workspace-restore-row"
        onPick={connectWorkspaceAccount}
      />
    )

  // WebDAV's sign-in is typed, in a form where its consent would have opened.
  if (typingWebDavSignIn(account))
    return (
      <WebDavCard
        testid="workspace-restore-webdav-form"
        onConnect={login => connectWorkspaceAccount('webDav', login)}
        onCancel={forgetAccount}
      />
    )

  return (
    <div className={CARD}>
      <SettingsRow
        label={name ? t('Restore from {{provider}}', name) : t('Restore from a cloud account')}
        icon={
          account.provider ? (
            <ProviderMark provider={account.provider} size={16} />
          ) : (
            <CloudGlyph size={16} />
          )
        }
        testid="workspace-restore-row"
        control={
          restoring ? null : (
            // Withdrawn while the restore runs, with the form's own Switch
            // account: the account is spoken for, and a Cancel that the backend
            // would refuse is a lie.
            <Button
              variant="pale"
              size="md"
              testid="workspace-restore-cancel"
              onClick={forgetAccount}
            >
              {t('Cancel')}
            </Button>
          )
        }
      >
        {account.status === 'pending' && (
          <Note testid="workspace-restore-waiting">{waitingFor(t, account.provider)}</Note>
        )}
        {account.status === 'empty' && (
          <Note testid="workspace-restore-empty">
            {account.provider
              ? nothingToRestore(t, account.provider)
              : t('This account has nothing to restore')}
          </Note>
        )}
        {account.status === 'error' && (
          <Note tone="bad" testid="workspace-restore-error">
            {account.error || t('Something went wrong')}
          </Note>
        )}
        {(account.status === 'found' || restoring) && (
          <AccountRestoreForm
            files={account.files}
            selectedId={account.selectedId}
            onSelect={setupAccountSelect}
            busy={restoring}
            onRestore={restoreWorkspaceFromPending}
            onSwitchAccount={switchWorkspaceAccount}
          />
        )}
      </SettingsRow>
    </div>
  )
}
