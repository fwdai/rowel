import { call } from './client'
import type { EntryMeta } from './types'

/**
 * Health's "On this computer" (`src-tauri/src/plaintext`): files that keep a
 * secret in plain text. Desktop only. Rust reads the files and acts on them;
 * the webview is told paths, kinds and, for a `.env`, variable names. Never a
 * value.
 */

/** What a file found is: a `.env`, or a private key with no passphrase. */
export type PlaintextKind = 'env' | 'ssh'

export interface PlaintextFinding {
  path: string
  kind: PlaintextKind
  /** A `.env`'s variables that hold a value, in file order. */
  names: string[]
  /**
   * Whether the file can be moved into the lockbox: a `.env` with no value
   * over several lines, which `rowel run` could not read.
   */
  movable: boolean
  /** The title a `.env`'s item would take. */
  title: string | null
}

export interface PlaintextScan {
  /** The home folder, which paths are shortened under. */
  home: string
  findings: PlaintextFinding[]
}

/** Check the folders to check and the home folder's few known files. */
export const scanPlaintext = (): Promise<PlaintextScan> => call('plaintext_scan')

/**
 * Move a `.env` the last check found into the open lockbox, leaving
 * placeholders in the file. The new item.
 */
export const moveEnvFile = (path: string): Promise<EntryMeta> =>
  call('plaintext_move_env', { path })

/** Show a file the last check found in the system's file manager. */
export const revealFile = (path: string): Promise<void> => call('plaintext_reveal', { path })

/** Pick a folder in the system's dialog and add it. The list, or null if dismissed. */
export const addScanFolder = (): Promise<string[] | null> => call('plaintext_add_folder')

/** Take a folder off the list. The list as it now stands. */
export const removeScanFolder = (path: string): Promise<string[]> =>
  call('plaintext_remove_folder', { path })
