import { isMobile } from '@/lib/platform'
import Summary from './Summary'
import Monitors from './Monitors'
import AgentActivity from './AgentActivity'

// Settings › Health: where the lockbox stands (the way to its report), what
// keeps checking it, and what agents did with it. The last is the desktop's: a
// phone has no browser host or sidecar for an agent to come through, and
// Browser & agents is left off it for the same reason.
export default function Audit() {
  return (
    <>
      <Summary />
      <Monitors />
      {!isMobile && <AgentActivity />}
    </>
  )
}
