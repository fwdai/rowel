import type { TFunction } from 'i18next'
import { providerName, providerOpensBrowser, type Provider } from '@/api/provider'

/*
 * Copy that names where a vault syncs. A cloud is an account with a product
 * name, so the sentence says "your <provider> account"; a folder is neither,
 * so each sentence has a folder form of its own rather than "your Folder
 * account". The bare name (`providerName`) is for labels.
 */

/**
 * What to say while a connect is out, wherever one is drawn (the first run's
 * account screen, Settings › Sync, Workspaces › Restore). An OAuth provider's
 * connect is consent in a browser the user has to come back from, so the copy
 * waits on the provider by name; iCloud's is a check of the account the OS
 * already holds, which only the app is waiting on, so it says that instead,
 * and a folder's is the system's own folder dialog. With no provider named
 * yet — the backend's `pending` can arrive before any press named one — the
 * browser is still the right guess, since only a consent flow reaches that
 * state that way.
 */
export const waitingFor = (t: TFunction, provider: Provider | null): string => {
  if (!provider) return t('Waiting for the browser…')
  if (provider === 'folder') return t('Waiting for you to choose a folder…')
  const name = { provider: providerName(provider) }
  return providerOpensBrowser(provider)
    ? t('Waiting for {{provider}}…', name)
    : t('Checking your {{provider}} account…', name)
}

/** The fresh start's title while its connect is out. */
export const connectingTo = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? waitingFor(t, provider)
    : t('Connecting to {{provider}}…', { provider: providerName(provider) })

/** The sync chip's sentence once a run has landed. */
export const syncedWith = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('Synced with a folder')
    : t('Synced with {{provider}}', { provider: providerName(provider) })

/** The sync chip's sentence after a run that failed. */
export const syncFailedWith = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('Folder sync failed')
    : t('{{provider}} sync failed', { provider: providerName(provider) })

/** What carries the vault between devices, under Settings › Sync's headline. */
export const syncsThrough = (t: TFunction, provider: Provider, nearby: boolean): string => {
  if (provider === 'folder')
    return nearby ? t('Through a folder and nearby devices') : t('Through a folder')
  const name = { provider: providerName(provider) }
  return nearby ? t('Through {{provider}} and nearby devices', name) : t('Through {{provider}}', name)
}

/** Where a new lockbox will sync, on its preview. */
export const syncsTo = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('Syncs to a folder')
    : t('Syncs to {{provider}}', { provider: providerName(provider) })

/** The row a restore under Lockboxes runs in, once a provider is picked. */
export const restoreFrom = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('Restore from a folder')
    : t('Restore from {{provider}}', { provider: providerName(provider) })

/** The first run's row for a provider, under "Which cloud do you sync through?". */
export const continueWith = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('Continue with a folder')
    : t('Continue with {{provider}}', { provider: providerName(provider) })

/** The press that starts a connect, where the button stands alone. */
export const connectTo = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('Sync to a folder')
    : t('Connect {{provider}}', { provider: providerName(provider) })

/**
 * A provider's row in a list of them, under its name: only the two that are
 * not a product need one, a folder and WebDAV.
 */
export const providerHint = (t: TFunction, provider: Provider): string | undefined => {
  if (provider === 'folder')
    return t('A folder on this computer, carried to your other devices by whatever you choose')
  if (provider === 'webDav')
    return t('A folder on your own server, such as Nextcloud, ownCloud or a Synology')
  return undefined
}

/** The connect could not reach what it was pointed at. */
export const didNotAnswer = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('The folder could not be used')
    : t('{{provider}} did not answer', { provider: providerName(provider) })

/** The first run found a vault where it meant to start a fresh one. */
export const alreadyHasData = (t: TFunction, provider: Provider): string => {
  if (provider === 'folder') return t('This folder already has Rowel data')
  if (provider === 'webDav') return t('This WebDAV folder already has Rowel data')
  return t('This {{provider}} already has Rowel data', { provider: providerName(provider) })
}

/** The first run's restore found nothing to restore. */
export const holdsNoData = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('This folder has no Rowel data. Start fresh and it will sync here.')
    : t('This {{provider}} account has no Rowel data. Start fresh and it will sync here.', {
        provider: providerName(provider)
      })

/** A restore under Lockboxes found nothing to restore. */
export const nothingToRestore = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('This folder has nothing to restore')
    : t('This {{provider}} account has nothing to restore', { provider: providerName(provider) })

/** The heading over the account's lockboxes this device does not hold. */
export const inYourAccount = (t: TFunction, provider: Provider): string =>
  provider === 'folder'
    ? t('In your sync folder')
    : t('In your {{provider}} account', { provider: providerName(provider) })

/** What deleting a lockbox that syncs does to the copy it syncs to. */
export const deleteNote = (t: TFunction, provider: Provider, everywhere: boolean): string => {
  if (provider === 'folder')
    return everywhere
      ? t(
          'This removes the lockbox from this device and deletes its copy in the sync folder. Your other devices will stop syncing it.'
        )
      : t(
          'This removes the lockbox and everything in it from this device. Its copy in the sync folder is left where it is.'
        )
  const name = { provider: providerName(provider) }
  return everywhere
    ? t(
        'This removes the lockbox from this device and deletes its copy in {{provider}}. Your other devices will stop syncing it.',
        name
      )
    : t(
        'This removes the lockbox and everything in it from this device. A copy in {{provider}} is left where it is, so the account still holds it.',
        name
      )
}
