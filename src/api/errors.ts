import { t } from '@/i18n'
import { MIN_LENGTH } from '@/services/strength'

/**
 * Every command rejection from Rust arrives as one of these. The `kind` is what
 * screens branch on — the message is for the user and may be shown as is, but
 * matching on its text is how the same failure used to read differently on two
 * screens the moment Rust reworded it.
 */
export type BackendErrorKind =
  | 'invalidPassword'
  | 'keyFileMissing'
  | 'vaultTooNew'
  | 'tooManyAttempts'
  | 'locked'
  | 'staleSession'
  | 'notFound'
  | 'cancelled'
  | 'syncNotConfigured'
  | 'unsupported'
  | 'unrecognized'
  | 'shareLinkInvalid'
  | 'shareExpired'
  | 'shareTooNew'
  | 'shareTooLarge'
  | 'entryTooLargeToShare'
  | 'shareNotOwned'
  | 'shareNeedsSync'
  | 'setupBusy'
  | 'syncBusy'
  | 'accountNotConnected'
  | 'noRemoteVault'
  | 'newPasswordUnavailable'
  | 'alreadySetUp'
  | 'primaryWorkspaceOnly'
  | 'workspaceNameRequired'
  | 'workspacePasswordRequired'
  | 'lastWorkspace'
  | 'vaultAlreadyOpen'
  | 'vaultNotInAccount'
  | 'vaultDeletedRemotely'
  | 'passwordChangedRemotely'
  | 'vaultUnderRetiredPassword'
  | 'clockSkew'
  | 'vaultPasswordRequired'
  | 'recoveryCodeMalformed'
  | 'recoveryCodeTypo'
  | 'recoveryCodeWrong'
  | 'noRecoveryKit'
  | 'recoveryGroupMismatch'
  | 'passwordReentryDue'
  | 'passwordTooShort'
  | 'fileTooLarge'
  | 'fileNotText'
  | 'encryptedExport'
  | 'vaultFull'
  | 'sealedUnderAnotherKey'
  | 'io'
  | 'serde'
  | 'crypto'
  | 'other'

export interface BackendError {
  kind: BackendErrorKind
  message: string
  /** Only on `tooManyAttempts`: seconds until another attempt is accepted. */
  retryAfterSecs?: number
  /** Only on `vaultPasswordRequired`: the lockbox to move onto the vault password. */
  workspaceId?: string
  /** Only on `passwordReentryDue`: how often, in days, the master password is asked for. */
  reentryDays?: number
}

export const isBackendError = (error: unknown): error is BackendError =>
  typeof error === 'object' &&
  error !== null &&
  typeof (error as BackendError).kind === 'string' &&
  typeof (error as BackendError).message === 'string'

export const errorKind = (error: unknown): BackendErrorKind | null =>
  isBackendError(error) ? error.kind : null

/**
 * A rejection as something showable. Empty when there is nothing worth
 * repeating, so a caller can fall back to its own wording with `||`.
 */
export const messageOf = (error: unknown): string =>
  isBackendError(error) ? error.message : error instanceof Error ? error.message : ''

/**
 * A rejection as copy the user can read in their own language. Rust's `message`
 * is English source text, so anything with a stable meaning to a user is said
 * here instead of repeated from the wire. `io`, `serde`, `crypto` and `other`
 * carry a path, a parser position or a driver's words — diagnostics, not copy —
 * so those keep the raw message, as does anything that is not a `BackendError`.
 *
 * `unsupported` keeps its message too, for a different reason: Rust builds it
 * per call site ("a login whose only secret is a passkey cannot be shared"), and
 * a translated "not supported here" would throw away the only part the user can
 * act on.
 */
export const describeError = (error: unknown): string => {
  if (!isBackendError(error)) return messageOf(error)

  switch (error.kind) {
    case 'invalidPassword':
      return t('Incorrect Master Password')
    case 'keyFileMissing':
      return t(
        "This lockbox's key file, vault.kdf.json, is missing, so no password can open it. Put the file back next to vault.db, or restore the lockbox on another device from a backup file or your cloud account."
      )
    case 'vaultTooNew':
      return t('Vault needs a newer version of the app')
    case 'tooManyAttempts':
      return t('Too many failed attempts. Try again in {{seconds}}s', {
        seconds: error.retryAfterSecs ?? 0
      })
    case 'locked':
      return t('Vault is locked')
    case 'staleSession':
      return t('The vault changed while this was running. Try again.')
    case 'notFound':
      return t('Item not found')
    case 'cancelled':
      return t('Cancelled')
    case 'syncNotConfigured':
      return t('Sync is not set up')
    case 'unrecognized':
      return t('Nothing recognized')
    case 'shareLinkInvalid':
      return t('This is not a valid share link')
    case 'shareExpired':
      return t('This share has expired or was revoked')
    case 'shareTooNew':
      return t('This share was made by a newer version of the app')
    case 'shareTooLarge':
      return t('This share is too large to open')
    case 'entryTooLargeToShare':
      return t('This entry is too large to share. Shorten its note or fields.')
    case 'shareNotOwned':
      return t('This share was created in another lockbox')
    case 'shareNeedsSync':
      return t('Sync this lockbox once before sharing from it')
    case 'setupBusy':
      return t('Another setup step is still running')
    case 'syncBusy':
      return t('Wait for the sync in progress to finish')
    case 'accountNotConnected':
      return t('Connect an account first')
    case 'noRemoteVault':
      return t('This account has nothing to restore')
    case 'newPasswordUnavailable':
      return t('The new master password can’t be checked yet. Try again in a moment.')
    case 'alreadySetUp':
      return t('This device is already set up')
    case 'primaryWorkspaceOnly':
      return t('Unlock the primary lockbox first')
    case 'workspaceNameRequired':
      return t('A lockbox needs a name')
    case 'workspacePasswordRequired':
      return t('A lockbox needs a master password')
    case 'lastWorkspace':
      return t('This is the only lockbox on this device')
    case 'vaultAlreadyOpen':
      return t('This lockbox is already on this device')
    case 'vaultNotInAccount':
      return t('This account holds other lockboxes')
    case 'vaultDeletedRemotely':
      return t(
        'This lockbox was marked as deleted from its account, but it may still be intact. You can re-upload the copy on this device.'
      )
    case 'passwordChangedRemotely':
      return t(
        'The master password of this lockbox was changed on another device. Enter the new one to keep syncing.'
      )
    case 'vaultUnderRetiredPassword':
      return t(
        'The account holds this lockbox under a master password this device has already replaced, so syncing has stopped.'
      )
    case 'clockSkew':
      return t(
        'The clocks on these two devices are too far apart to sync safely. Set both to the correct time.'
      )
    case 'vaultPasswordRequired':
      return t('This lockbox has a different password. Enter the vault password to move it over.')
    case 'recoveryCodeMalformed':
      return t('A recovery code is 30 letters and digits')
    case 'recoveryCodeTypo':
      return t('This code has a typo in it. Check it against your recovery kit.')
    case 'recoveryCodeWrong':
      return t('This recovery code does not open this vault')
    case 'noRecoveryKit':
      return t('This vault has no recovery kit on this device')
    case 'recoveryGroupMismatch':
      return t("That doesn't match the group shown. Check what you wrote down.")
    case 'passwordReentryDue': {
      const days = reentryDueDays(error)
      return days === null ? messageOf(error) : reentryReason(days)
    }
    case 'passwordTooShort':
      return t('Use at least {{count}} characters', { count: MIN_LENGTH })
    case 'fileTooLarge':
      return t('This file is too large')
    case 'fileNotText':
      return t('This file is not text')
    case 'encryptedExport':
      return t('This export is encrypted. Export again without encryption, then import that file.')
    case 'vaultFull':
      return t("This vault's attachments are at their limit ({{limit}})", { limit: '128 MB' })
    case 'sealedUnderAnotherKey':
      return t("This lockbox's key was sealed under a different key, so this device cannot open it.")
    default:
      return messageOf(error)
  }
}

/**
 * The lockbox a rejection says opened with a password other than the vault
 * password — and so is waiting to be moved onto it — or `null` for any other
 * rejection.
 */
export const vaultPasswordRequiredFor = (error: unknown): string | null =>
  errorKind(error) === 'vaultPasswordRequired' &&
  typeof (error as BackendError).workspaceId === 'string'
    ? ((error as BackendError).workspaceId as string)
    : null

/**
 * How often the master password is asked for, in days, when a rejection is a
 * biometric unlock refused because it is due — or `null` for any other.
 */
export const reentryDueDays = (error: unknown): number | null =>
  errorKind(error) === 'passwordReentryDue' &&
  typeof (error as BackendError).reentryDays === 'number'
    ? ((error as BackendError).reentryDays as number)
    : null

/**
 * Why biometric unlock has given way to the master password, every `days`
 * days: the one sentence for it, whether the launch probe said so or a
 * refused unlock did. With an org lockbox in front (`org`) the lock screen
 * cannot take the master password, so the sentence says where it can.
 */
export const reentryReason = (days: number, org = false): string =>
  org
    ? t(
        "Switch to your main lockbox and enter your master password there. Rowel asks for it every {{days}} days so you don't forget it.",
        { days }
      )
    : t(
        "Enter your master password. Rowel asks for it every {{days}} days so you don't forget it.",
        { days }
      )

export const isTooManyAttempts = (
  error: unknown
): error is BackendError & { retryAfterSecs: number } =>
  errorKind(error) === 'tooManyAttempts' &&
  typeof (error as BackendError).retryAfterSecs === 'number'
