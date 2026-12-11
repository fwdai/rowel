import { boot, bootQuick } from './boot'
import { keyCode } from './utils/keys'
import { QUICK_WINDOW, windowLabel } from './lib/windows'
// Design tokens + base (Tailwind v4). Sole stylesheet now the SASS is gone.
// Type comes from the OS system stack (see --font-sans) — no bundled webfonts.
import './styles/theme.css'

// Disable browser reload shortcuts (Cmd/Ctrl+R, F5) inside the webview: a
// reload throws away the unlocked session and drops the user back on the lock
// screen, which is never what the keystroke was meant to do here. Read off the
// physical key, so the block holds on a layout that prints something other
// than `r` there.
const blockReloadShortcuts = () => {
  window.addEventListener('keydown', e => {
    const code = keyCode(e)
    const isReload = code === 'F5' || ((e.metaKey || e.ctrlKey) && code === 'KeyR')
    if (isReload) e.preventDefault()
  })
}

blockReloadShortcuts()

// Both windows load this bundle; the label Rust gave the window says which app
// to start.
void (windowLabel() === QUICK_WINDOW ? bootQuick() : boot())

// E2E state-reset bridge. Dynamic import behind the DEV flag: Vite substitutes
// a literal `false` here for production builds, so the branch — and the module
// behind it — never reach a shipped bundle. E2E runs against the dev server.
if (import.meta.env.DEV) {
  void import('./lib/e2e').then(({ installE2EBridge }) => installE2EBridge())
}
