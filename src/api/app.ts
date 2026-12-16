import { call } from './client'
import type { SyncStatus } from './sync'
import type { GeneratorOptions } from './tools'
import type { Provider } from './provider'
import type { RecoveryKitStatus } from './recovery'
import type { BiometricMode, BiometryType, Workspace } from './types'
import type { Accent, ThemePreference } from '@/theme'
import type { ShortcutOverrides } from '@/lib/shortcuts'

export type DateFormat = 'MM/DD/YYYY' | 'DD.MM.YYYY' | 'YYYY-MM-DD'

/**
 * Whether Rust hears the OS locking. Arrives as `oslock:status` and as one
 * `osLockStatus` asked after subscribing; `seq` orders the two.
 */
export interface OsLockStatus {
  supported: boolean
  seq: number
}

// The order the segmented control offers them in.
export const DATE_FORMATS: DateFormat[] = ['MM/DD/YYYY', 'DD.MM.YYYY', 'YYYY-MM-DD']

export type SortMode = 'recent' | 'created' | 'alpha'

// In menu order, which is also what ⌘1, ⌘2, … number.
export const SORT_MODES: SortMode[] = ['alpha', 'recent', 'created']

/**
 * Every preference, owned and persisted by Rust (`settings.json` in the app
 * data dir). The unions narrow what Rust stores as plain strings — a value from
 * a hand-edited file that matches no branch is put back to its default by
 * `store/prefs` on the way in.
 */
export interface Settings {
  /** Light by default, dark opt-in, or follow the OS. */
  theme: ThemePreference
  /** The accent colour; ink by default (see `theme/index.ts`). */
  accent: Accent
  /** The entry list's order. Recency first: the list is a working surface. */
  sort: SortMode
  /** Off by default: the HIBP breach check makes an outbound request. */
  breachCheck: boolean
  /** Idle seconds before the vault seals itself; enforced by Rust. */
  autolockSecs: number
  /** Lock with the OS instead of `autolockSecs`, which stays the fallback. */
  autolockFollowsOs: boolean
  /** How long a copied secret lingers before the clipboard is cleared (ms). */
  clipboardTimeoutMs: number
  /** Desktop, off by default: a copy sends the window away (`services/copy`). */
  hideOnCopy: boolean
  /**
   * Desktop, on by default: a found update is downloaded and staged without
   * asking. Off, it is only announced (`api/autoUpdate`).
   */
  autoUpdate: boolean
  /**
   * macOS and Windows, off by default: off, Rust asks the system to leave the
   * window out of screen captures (never in a debug build).
   */
  allowScreenshots: boolean
  /**
   * On by default: website icons are fetched from each saved site and passport
   * emblems from the app's website. Off, Rust makes neither request and
   * answers from the lockbox's cache alone.
   */
  fetchIcons: boolean
  dateFormat: DateFormat
  /** An explicit language choice; null means "follow the OS". */
  locale: string | null
  /** Seed values for every new password, shared with the ⌘G dialog. */
  generator: GeneratorOptions
  /**
   * Desktop: the shortcuts the user moved to another key, by action — the
   * defaults are `lib/shortcuts`. Per device and never synced: a key that suits
   * one keyboard can clash on another.
   */
  shortcuts: ShortcutOverrides
  /** Days after the master password was last typed that biometric unlock asks for it; enforced by Rust. */
  passwordReentryDays: number
  /**
   * Desktop: the folders Health checks for `.env` files, as absolute paths.
   * Read-only here: Rust refuses a `set_settings` patch naming them, and a
   * folder is added only through the system dialog (`api/plaintext`).
   */
  scanFolders: string[]
}

// The intervals the row offers, in its order, and the one a fresh install
// starts on. Rust holds a file to the same three (`settings::normalize`).
export const REENTRY_DAYS = [7, 14, 30]
export const DEFAULT_REENTRY_DAYS = 14

/**
 * Patch one or more preferences. Rust merges the patch over the file, persists
 * it, re-arms the auto-lock when that changed, and hands back the whole result.
 */
export const setSettings = (patch: Partial<Settings>): Promise<Settings> =>
  call('set_settings', { patch })

/**
 * Everything the shell needs to decide what to draw, in one round trip: is
 * there data on disk, which language, whether sync and scanning exist here, and
 * how the biometric gate stands. It was four probes on boot and three more
 * scattered over the app, all of which raced each other.
 */
export interface AppStatus {
  initialized: boolean
  version: string
  /** Every preference, hydrated into the prefs store at boot (`boot.ts`). */
  settings: Settings
  /**
   * The OS locale, already narrowed to a catalog the app ships. Read from the
   * system rather than `navigator.language`, which reports the webview engine's
   * configuration and disagrees with the OS on some Linux and Windows setups.
   */
  locale: string
  /**
   * Sync exactly as `sync:status` carries it (see `api/sync`), so the store has
   * one value to hold whether it came from the probe or from an event — and one
   * place for every screen to read "does this vault sync" from.
   */
  sync: SyncStatus
  /**
   * The providers this build can connect, in picker order. Google Drive and
   * Dropbox are always there; iCloud only on a macOS or iOS build signed for
   * it. Every picker draws exactly this list, so the frontend never has to know
   * which platform or entitlement decides.
   */
  providers: Provider[]
  /**
   * Whether this platform has a text recognizer at all. False on Linux and on a
   * Windows without an OCR language pack, where the UI offers no scanning.
   */
  scanSupported: boolean
  /**
   * Whether this build can connect to a Rowel Server: the sign-in comes back
   * through the browser, which the desktop listens for and the phone cannot
   * yet. Settings › Lockboxes draws the whole Rowel Server section from this,
   * as the pickers draw from `providers`, rather than guessing at the platform.
   */
  orgConnect: boolean
  biometric: {
    /** Enrolled *and* usable right now. */
    available: boolean
    /**
     * Whether enrolling would work on this device (gated store + hardware),
     * before anyone has enrolled. `available` also demands an enrollment, so on
     * a fresh install it can only ever say no — this is what onboarding asks.
     */
    canEnroll: boolean
    type: BiometryType
    mode: BiometricMode | null
    /**
     * Only when biometric unlock would refuse right now because the master
     * password is due: how often it is asked for, in days. The lock screen
     * starts on the password with the reason instead of offering the gate.
     */
    passwordDue?: number
  }
  /**
   * Every workspace on this install, primary first — exactly one until the
   * user makes a second, which is what keeps the whole feature off screen
   * until there is something to switch between.
   */
  workspaces: Workspace[]
  /** Which of them the fields above describe. */
  activeWorkspace: string
  /** The vault's recovery kit, read off the main lockbox (see `api/recovery`). */
  recoveryKit: RecoveryKitStatus
}

export const appStatus = (): Promise<AppStatus> => call('app_status')

/**
 * Tell Rust the shell is on screen, which is what reveals the window (see
 * `src-tauri/src/window.rs`). Called the moment the splash is armed, so the
 * window appears on the first frame of the choreography rather than at some
 * page-load milestone the animation knows nothing about. A fallback timer
 * reveals it anyway, so failing to call this costs a delay, not a window.
 */
export const appReady = (): Promise<void> => call('app_ready')

/**
 * Desktop only: step aside so focus goes back to the app the user came from —
 * the whole app hidden on macOS, the window minimized elsewhere.
 */
export const hideWindow = (): Promise<void> => call('hide_window')

/**
 * The backup the OS asked the app to open before this shell was listening for
 * `file:opened` — a launch by double-clicking one. Rust hands it over once;
 * null on every ordinary launch. Asked after subscribing to events (`App.tsx`),
 * so anything opened from then on arrives as the event instead.
 */
export const takeOpenedFile = (): Promise<string | null> => call('take_opened_file')

export const osLockStatus = (): Promise<OsLockStatus> => call('os_lock_status')
