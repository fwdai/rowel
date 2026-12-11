import { getCurrentWindow } from '@tauri-apps/api/window'

// The labels Rust gives its windows (`window::MAIN`, `quick::LABEL`). Both load
// this same bundle; `main.tsx` picks what to draw by which one it is in.
export const MAIN_WINDOW = 'main'
export const QUICK_WINDOW = 'quick'

/** This webview's window label; the main window's on a host that is not Tauri. */
export const windowLabel = (): string => {
  try {
    return getCurrentWindow().label
  } catch {
    return MAIN_WINDOW
  }
}
