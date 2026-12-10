import { create } from 'zustand'
import { describeError } from '@/api/errors'
import {
  addScanFolder,
  importSshKey,
  moveEnvFile,
  removeScanFolder,
  scanPlaintext,
  type PlaintextFinding,
  type PlaintextScan
} from '@/api/plaintext'
import { usePrefs } from './prefs'
import { addWritten } from './vault'

/**
 * Health's "On this computer" (desktop): what the last check for secrets kept
 * in plain text found. Paths, kinds and variable names; never a value. Wiped
 * on lock with the rest of the session (`clearSession`), as Rust drops what
 * the check kept when the session ends.
 */
interface PlaintextState {
  /** The last check's answer; null until one has landed this session. */
  scan: PlaintextScan | null
  checking: boolean
  /** Why the last check failed, in words. */
  error: string | null
}

const INITIAL: PlaintextState = { scan: null, checking: false, error: null }

export const usePlaintext = create<PlaintextState>()(() => INITIAL)

// Which check is the newest: an answer to an older one, or to one sent before
// a lock, is dropped.
let latest = 0

export const checkPlaintext = async () => {
  const run = ++latest
  usePlaintext.setState({ checking: true })
  try {
    const scan = await scanPlaintext()
    if (run === latest) usePlaintext.setState({ scan, error: null })
  } catch (reason) {
    if (run === latest) usePlaintext.setState({ error: describeError(reason) })
  } finally {
    if (run === latest) usePlaintext.setState({ checking: false })
  }
}

export const resetPlaintext = () => {
  latest++
  usePlaintext.setState(INITIAL, true)
}

// A file acted on is no finding any more.
const forget = (path: string) =>
  usePlaintext.setState(({ scan }) => ({
    scan: scan && { ...scan, findings: scan.findings.filter(finding => finding.path !== path) }
  }))

/**
 * Move a `.env` into the open lockbox, or import an SSH key: the item is
 * listed like any save, and the file leaves the findings.
 */
export const bringIntoVault = async (finding: PlaintextFinding) => {
  const meta = finding.kind === 'env' ? await moveEnvFile(finding.path) : await importSshKey(finding.path)
  addWritten(meta)
  forget(finding.path)
  return meta
}

/** Pick a folder to check in the system's dialog, then check again. */
export const addCheckedFolder = async () => {
  const folders = await addScanFolder()
  if (!folders) return
  usePrefs.setState({ scanFolders: folders })
  void checkPlaintext()
}

/** Stop checking a folder, then check again. */
export const removeCheckedFolder = async (path: string) => {
  usePrefs.setState({ scanFolders: await removeScanFolder(path) })
  void checkPlaintext()
}
