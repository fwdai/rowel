import type { ReactNode } from 'react'
import { cx } from '@/utils/cx'
import type { MascotState } from '../Mascot'
import Rings from './Rings'

interface Props {
  /** The figure's measure. The stage stands a tenth of it clear on each side. */
  size?: number
  /** What the figure is doing, so the shadow under it answers the move. */
  state?: MascotState
  /** Off when what stands here is not the mascot and casts none. */
  shadow?: boolean
  children: ReactNode
}

// Where the mascot stands on an auth screen: the light pooled behind it, the
// rings raked into the ground around it, and the shadow it hovers over. The
// glow and the rings are painted behind everything (`-z-1`) and run far past
// the stage, so the ground under it has to isolate and clip them — AuthShell
// does both.
//
// The shadow sits just under the figure and moves with it: it narrows and
// fades as the mascot rises on its hover or its cheer, and holds still while
// the mascot shakes its head, which never leaves the ground.
export default function MascotStage({
  size = 100,
  state = 'idle',
  shadow = true,
  children
}: Props) {
  const shadowAnim =
    state === 'success'
      ? 'animate-[cheer-shadow_780ms_var(--ease-swift)_both]'
      : state === 'error'
        ? undefined
        : 'animate-[float-shadow_5.2s_ease-in-out_infinite]'

  return (
    <div
      className="relative grid flex-none place-items-center"
      style={{ width: size * 1.2, height: size * 1.2 }}
    >
      {/* Centred a little under the figure, so the light falls towards what
          the screen asks for, and small enough to fade out inside the
          smallest window: a pool of light needs the darker ground around it
          to read as one. */}
      <div
        aria-hidden
        className="pointer-events-none absolute left-1/2 top-1/2 -z-1 -mt-[320px] -ml-[500px] h-[740px] w-[1000px] bg-ground-glow"
      />
      <Rings />
      {children}
      {shadow && (
        <div
          aria-hidden
          className={cx(
            'pointer-events-none absolute left-1/2 rounded-[50%] bg-mascot-shadow',
            shadowAnim
          )}
          style={{
            top: size * 1.13,
            width: size * 0.58,
            height: size * 0.08,
            marginLeft: size * -0.29
          }}
        />
      )}
    </div>
  )
}
