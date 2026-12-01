import { memo, useId } from 'react'

// An ellipse centred a little under the figure, so the light falls towards
// what the screen asks for, and small enough to fade out inside the smallest
// window — a pool needs the ground around it to read as one. Its strength at
// each stop is the theme's (`--ground-glow-*`).
const POOL = { rx: 500, ry: 370, below: 50 }
const STOPS = [0, 0.32, 0.68, 1]

// The pool of light the mascot stands in: it keeps the figure, and the
// controls under it, on clean ground while the aurora colours the rest of the
// window (see Aurora).
//
// Drawn as the overflow of a 1px svg pinned to the centre of its positioned
// parent, on purpose: what an svg paints past its own box is paint only, so a
// drawing many times the stage's size gives the page nothing to scroll to and
// needs no ancestor to clip it — a clip there would cut the menus that drop
// over the same ground. Painted behind everything (`-z-1`), so the ground
// under it has to isolate (AuthShell does). Static, so drawn once.
function Backdrop() {
  const pool = `pool-${useId().replace(/\W/g, '')}`

  return (
    <svg
      aria-hidden
      width="1"
      height="1"
      className="pointer-events-none absolute left-1/2 top-1/2 -z-1 overflow-visible"
    >
      <defs>
        <radialGradient id={pool}>
          {STOPS.map((offset, index) => (
            <stop
              key={offset}
              offset={offset}
              stopColor="#fff"
              style={{ stopOpacity: offset === 1 ? 0 : `var(--ground-glow-${index})` }}
            />
          ))}
        </radialGradient>
      </defs>
      <ellipse cy={POOL.below} rx={POOL.rx} ry={POOL.ry} fill={`url(#${pool})`} />
    </svg>
  )
}

export default memo(Backdrop)
