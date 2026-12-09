import { call } from './client'
import type { UnlockResult } from './types'

/**
 * The vault's recovery kit as the launch probe reads it off the main lockbox.
 * `unsupported` is a vault whose main lockbox cannot have one (a legacy key
 * scheme), where nothing offers one. `createdAt` is known once the app key is:
 * a locked app knows only whether there is a kit to recover with.
 */
export interface RecoveryKitStatus {
  state: 'kit' | 'none' | 'unsupported'
  createdAt: number | null
}

/**
 * A code shown for the user to write down, held in Rust memory only until one
 * of its groups is typed back (`recoveryKitConfirm`). Nothing is on disk yet.
 */
export interface KitDraft {
  /** Six groups of five, dash-separated, as it is printed. */
  code: string
  /** Which group, 1 to 6, the user types back. */
  group: number
  createdAt: number
}

/**
 * A kit replaced or removed: every lockbox re-keyed under the same password.
 * `unchanged` are the lockboxes left on a password of their own, and so on
 * their old kit; `kit` is the new code a replace begins.
 */
export interface KitRekeyed {
  unchanged: string[]
  kit: KitDraft | null
}

/** A vault opened with its recovery code, already on the new master password. */
export interface Recovered {
  unlock: UnlockResult
  /** Lockboxes the code did not open, left on the password they had. */
  unchanged: string[]
}

/**
 * Begin a kit: `password` is proved as the master password, or — with none —
 * the session spends the one kit it may make without it (setup, a password
 * change, a kit replaced, a recovery).
 */
export const recoveryKitBegin = (password?: string): Promise<KitDraft> =>
  call('recovery_kit_begin', { password: password ?? null })

/**
 * Type a group of the code back. When it matches, the kit is written into
 * every lockbox and synced; `recoveryGroupMismatch` leaves it waiting.
 */
export const recoveryKitConfirm = (group: string): Promise<void> =>
  call('recovery_kit_confirm', { group })

/** Drop a kit begun and not confirmed. */
export const recoveryKitCancel = (): Promise<void> => call('recovery_kit_cancel')

/** End the kit with a re-key under the same password, and begin a new one. */
export const recoveryKitReplace = (password: string): Promise<KitRekeyed> =>
  call('recovery_kit_replace', { password })

/** End the kit with a re-key under the same password. */
export const recoveryKitRemove = (password: string): Promise<KitRekeyed> =>
  call('recovery_kit_remove', { password })

/**
 * Whether typed text is a recovery code, tried against nothing: rejects
 * `recoveryCodeMalformed` or `recoveryCodeTypo`.
 */
export const recoveryCodeCheck = (code: string): Promise<void> =>
  call('recovery_code_check', { code })

/** Open the locked vault with its code and put it on `newPassword`. */
export const recoverWithCode = (code: string, newPassword: string): Promise<Recovered> =>
  call('recover_with_code', { code, newPassword })
