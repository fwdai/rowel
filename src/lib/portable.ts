/**
 * Whether this is a portable copy: the Windows app run from a folder that
 * holds its own `data`, which leaves nothing on the machine it is run on. So
 * it offers nothing that would — no installer-run update, no browser or agent
 * registration, no command on the PATH.
 *
 * Settled when the process starts and injected before any script runs
 * (`commands::app::Boot`), so it is a constant like the platform ones. False
 * wherever nothing was injected: vitest, a plain browser.
 */
export const isPortable = typeof window !== 'undefined' && window.__ROWEL_BOOT__?.portable === true

/** The newest portable copy. Version-free, like every download link in the README. */
export const PORTABLE_DOWNLOAD_URL =
  'https://github.com/fwdai/rowel/releases/latest/download/Rowel_x64-portable.zip'
