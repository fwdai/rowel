import { useUi } from '@/store'
import RecoveryKitDialog from './RecoveryKitDialog'

/**
 * The recovery kit dialog, mounted once here in the shell's overlays: Settings
 * opens it with a code begun, a password change and a recovery open it with
 * an offer (`showRecoveryKit`, `offerRecoveryKit`). A lock drops it with the
 * rest of the session's surfaces, and Rust drops the code with the session.
 */
export default function RecoveryKit() {
  const dialog = useUi(state => state.recoveryKit)
  return dialog ? <RecoveryKitDialog dialog={dialog} /> : null
}
