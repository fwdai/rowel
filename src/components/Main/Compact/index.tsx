import { useVault, useUi, selectBatch } from '@/store'
import { useVisualViewport, viewportStyle } from '@/hooks/useVisualViewport'
import Attached from '../Generator/Attached'
import Reading from '../Scan/Reading'
import { useReading } from '../Scan/useReading'
import Entry from './Entry'
import Generator from './Generator'
import Health from './Health'
import Settings from './Settings'
import Vault from './Vault'
import TabBar from './TabBar'
import Stack from './Stack'
import { TAB_BAR_CLEARANCE } from './chrome'

/**
 * The phone shell: a tab root, and at most one screen pushed over it, both
 * derived from the store.
 *
 * There is no router. The screens are the rows of the navigation model
 * (docs/compact-shell.md) that the store makes true — a draft or an edit is the
 * form, a surface opened over the vault is that surface, a selection is the
 * detail, otherwise the root for the view: Health's report, or the list.
 * Nothing here is new state, so ⌘K, the tray and a save all navigate by doing
 * what they already do.
 *
 * The order matters in one place: the two roots that can be *opened* while a row
 * is selected (Settings, the standalone generator) come before the selection, or
 * ⌘G with an entry on screen would set `generator.open` and change nothing
 * visible. A draft still wins over all of it — it is the one screen with
 * unsaved work on it. Tabs clear the selection through `setView` anyway.
 *
 * The root stays mounted under a pushed screen (`Stack`), with its tab bar,
 * so it keeps its scroll and is there to come back to — receding under a push
 * and sliding back under an edge swipe. It is inert the while: switching view
 * from under a form would drop the draft out from under it.
 */
export default function Compact() {
  const writing = useVault(state => state.creating !== null || state.editing)
  // A batch picked on the wide shell opens nothing: the window narrowed under
  // it lands on the list, where a tap ends it.
  const entry = useVault(state => state.currentId !== null && !selectBatch(state))
  const settings = useUi(state => state.settings)
  const health = useUi(state => state.view === 'health')
  // The standalone generator is a root here. Opened from a password row it
  // carries somewhere to put the value, and stays the overlay it is on the
  // desktop — that one is `Attached`, below.
  const generator = useUi(
    state => state.generator.open && !state.generator.apply && !state.generator.ssh
  )
  const reading = useReading()
  const viewport = useVisualViewport()
  // A root is over the selection, so the bar it is left by has to stay up.
  const pushed = writing || (entry && !settings && !generator)

  return (
    <>
      <div
        data-testid="compact-shell"
        style={viewportStyle(viewport)}
        // The ground is painted here as well as on each screen, so nothing of
        // the main root's darker `bg-app` shows between them — nor under a
        // navigation bar with buttons on it, which the shell ends above so
        // that no screen in it has to know the bar is there.
        className="relative flex h-full min-h-0 flex-col bg-screen pb-(--bar-bottom)"
      >
        {/* The entry screen is one component for reading and writing, in one
            slot, so React keeps the instance — and with it the one reveal —
            across the step from one to the other. The form rises rather than
            pushes: it is a mode, not a step along a path. */}
        <Stack
          motion={writing ? 'rise' : 'push'}
          under={
            <>
              {settings ? (
                <Settings />
              ) : generator ? (
                <Generator />
              ) : health ? (
                <Health />
              ) : (
                <Vault />
              )}
              {/* A scan under way takes the screen its form will rise over.
                  Laid over the root rather than in its place, so the list
                  keeps its scroll, and under the tab bar, so the way out of
                  a long read is still there. */}
              {reading && (
                <div
                  className={`animate-fade absolute inset-0 grid place-items-center bg-screen px-8 pt-(--safe-top) ${TAB_BAR_CLEARANCE}`}
                >
                  <Reading />
                </div>
              )}
              {/* Pinned to the root's layer, so it goes where the root goes. */}
              <TabBar />
            </>
          }
          over={pushed && <Entry />}
        />
      </div>
      {/* Outside the shell, like every fixed overlay: the shell carries
          `viewportStyle`'s translate, which makes it the containing block of
          anything `fixed` inside it — the sheet would take the keyboard offset
          a second time. */}
      <Attached />
    </>
  )
}
