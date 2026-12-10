import { call } from './client'
import type { EntryMeta } from './types'

/**
 * Health's "On this computer" (`src-tauri/src/plaintext`): files that keep a
 * secret in plain text. Desktop only. Rust reads the files and acts on them;
 * the webview is told paths, kinds and, for a `.env`, variable names and the
 * placeholders that would replace their values. Never a value.
 */

/** What a file found is: one to move, one to import, or one only reported. */
export type PlaintextKind = 'env' | 'ssh' | 'aws' | 'npmrc' | 'netrc'

export interface PlaintextFinding {
  path: string
  kind: PlaintextKind
  /** A `.env`'s variables that hold a value, in file order. */
  names: string[]
  /**
   * Each of those as the file would hold it after a move. Empty for a `.env`
   * with a value over several lines, which `rowel run` cannot read and is not
   * moved.
   */
  placeholders: string[]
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

/** Import an SSH key the last check found. The file stays. The new item. */
export const importSshKey = (path: string): Promise<EntryMeta> =>
  call('plaintext_import_ssh', { path })

/** Show a file the last check found in the system's file manager. */
export const revealFile = (path: string): Promise<void> => call('plaintext_reveal', { path })

/** Pick a folder in the system's dialog and add it. The list, or null if dismissed. */
export const addScanFolder = (): Promise<string[] | null> => call('plaintext_add_folder')

/** Take a folder off the list. The list as it now stands. */
export const removeScanFolder = (path: string): Promise<string[]> =>
  call('plaintext_remove_folder', { path })
