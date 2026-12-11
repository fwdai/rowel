import { call } from './client'

export interface GeneratorOptions {
  length: number
  numbers: boolean
  symbols: boolean
  uppercase: boolean
  lowercase?: boolean
  exclude?: string
  excludeSimilarCharacters?: boolean
  strict?: boolean
}

export const generatePassword = (options: GeneratorOptions): Promise<string> =>
  call('generate_password', { options })

// A generated ed25519 keypair, keyed like the `ssh` draft so it can be handed
// to `startEntry` as a prefill without a translation step — which is why it is
// an alias rather than an interface: only the former gets the implicit index
// signature that `Record<string, string>` wants.
export type SshKeyPair = {
  privateKey: string
  publicKey: string
  fingerprint: string
}

// A new unencrypted ed25519 keypair. `comment` is the label on the public line.
export const generateSshKey = (comment?: string): Promise<SshKeyPair> =>
  call('generate_ssh_key', { comment: comment || null })

export interface OtpResult {
  code: string
  time: number // seconds left in the current window
  period: number // how long that window is — 30s unless the seed said otherwise
}

// `secret` is a bare base32 seed or a whole otpauth:// URI; the backend reads
// the digits, period and algorithm off the latter.
export const generateOtp = (secret: string): Promise<OtpResult> =>
  call('generate_otp', { secret })

export interface AuditItem {
  score: number // zxcvbn strength, 0 (weakest) to 4 (strongest)
  isWeak: boolean
  isRepeating: boolean
  breached: boolean // exposed in a known breach (only when the breach check is enabled)
  reuseGroup?: number // shared by every entry with the same password; absent when no other has it
  breachCount?: number // times seen in breaches, 0 when clean; absent when not checked or the lookup failed
  unsecured?: boolean // one of the login's websites is plain http on a public host, so the password travels unencrypted
}

// Keyed by entry id; only entries that have a password are included.
export type Audit = Record<string, AuditItem>

export const getAudit = (checkBreaches: boolean): Promise<Audit> =>
  call('get_audit', { checkBreaches })

// What the OS text recognizer read out of one image: the kind of secret it is,
// and its fields keyed exactly like that kind's draft.
/**
 * The OS file dialog for a file the backend will then read, opened from Rust
 * rather than through the dialog plugin here: every command that reads a path
 * the webview names reads only one the backend itself watched the user choose, and the picker
 * that runs there is what makes the choice one it saw. `null` when the dialog
 * was dismissed.
 *
 * `label` names the filter in the dialog's own chrome, so it comes from the
 * catalogue the webview owns. `'env'` takes any file — an env file may be
 * named anything — and so does `'attachment'`. `'photo'` is an attachment
 * pick under the image filter: on a phone that opens the photo library rather
 * than the file browser, and what it picks is readable only as an attachment.
 * `'import'` is a password manager's export, `'importImages'` pictures of an
 * authenticator's QR codes to import (several at once, see `pickFiles`),
 * `'backup'` a `.rowel` to restore,
 * `'importBackup'` either backup Settings › Import takes and `'lockboxBackup'`
 * a `.rowel` alone, restored as a lockbox (see `@/services/pickers`).
 * `browse` asks a phone for the file browser even under an image filter (a
 * photo kept in Files); the desktop's one dialog ignores it.
 *
 * Rejects when the pick fails. Called only by `pickFileToRead`
 * (`@/services/pickers`), which shows that failure.
 */
export type PickKind =
  | 'image'
  | 'env'
  | 'attachment'
  | 'photo'
  | 'import'
  | 'importImages'
  | 'backup'
  | 'importBackup'
  | 'lockboxBackup'

export const pickFile = (
  kind: PickKind,
  label?: string,
  browse = false
): Promise<string | null> =>
  call('pick_file', { kind, label: label ?? null, ...(browse && { browse }) })

/** `pickFile` for several files at once: empty when the dialog was dismissed. */
export const pickFiles = (kind: PickKind, label?: string): Promise<string[]> =>
  call('pick_files', { kind, label: label ?? null })

export interface ScanResult {
  kind: 'card' | 'identity'
  fields: Record<string, string>
}

/**
 * Recognize a card or an identity document in the image at `path`.
 *
 * The path is the one the user already has (a drop, or `pickFileToRead`) — the
 * image is read where it lies and never copied. A path from anywhere else is
 * refused: the backend reads only what it saw the user choose. Rejects
 * `unrecognized` when the text is there but says neither.
 */
export const scanImage = (path: string): Promise<ScanResult> => call('scan_image', { path })

/**
 * Recognize a card or an identity document in a photo the webview holds —
 * what the phone's system picker handed its file input, which has no path on
 * disk. The bytes go over as the request's raw body (see `call`). No grant is
 * involved: nothing on disk is read for them.
 */
export const scanImageBytes = (image: Uint8Array): Promise<ScanResult> =>
  call('scan_image_bytes', image)

/**
 * What a picture's QR code held for the one-time-code field: the enrolment
 * link as the code spelled it, with who it is for; or why there is none — no
 * code, a code that sets up no one-time code, or a link the generator
 * refuses (counter-based, or parameters it cannot generate for). Read in Rust,
 * on every platform.
 */
export type OtpQr =
  | { status: 'found'; link: string; issuer: string | null; account: string | null }
  | { status: 'none' }
  | { status: 'notOtp' }
  | { status: 'refused' }

/** The QR code in the image at `path`, chosen as an image (`scanImage`'s terms). */
export const scanOtpQr = (path: string): Promise<OtpQr> => call('scan_otp_qr', { path })

/** The QR code in a photo the webview holds — the phone's camera. */
export const scanOtpQrBytes = (image: Uint8Array): Promise<OtpQr> =>
  call('scan_otp_qr_bytes', image)

/**
 * The QR code in the picture on the clipboard, read by Rust so the picture
 * never reaches the webview. Desktop only; no picture reads as `none`.
 */
export const scanOtpQrClipboard = (): Promise<OtpQr> => call('scan_otp_qr_clipboard')

// The site's favicon as a data: URI, or null when it has none. The backend
// fetches straight from the entry's own host (never a third-party favicon
// service) and caches on disk, so repeat calls are a file read.
export const fetchFavicon = (host: string): Promise<string | null> =>
  call('fetch_favicon', { host })

// A passport cover's coat of arms, by ISO 3166-1 alpha-3 country.
export const fetchEmblem = (country: string): Promise<string | null> =>
  call('fetch_emblem', { country })

export const copyToClipboard = (value: string, clearAfterMs?: number): Promise<void> =>
  call('copy_to_clipboard', { value, clearAfterMs })
