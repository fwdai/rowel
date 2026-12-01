import { memo, useId } from 'react'

// A soft ellipse round the figure, centred a little under it so the light
// reaches the controls below. Tight on purpose: the light is white at its
// heart and gone within a few hundred pixels, and it is that fall — not the
// brightness, which has nowhere to go — that makes it read as a halo. Its
// strength at each stop is the theme's (`--ground-glow-*`).
const POOL = { rx: 360, ry: 300, below: 26 }
const STOPS = [0, 0.3, 0.65, 1]

// The halo the mascot stands in: the one bright place on the grey ground, so
// the eye lands on the figure and the controls under it.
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
