import { memo, useId } from 'react'

// The pool of light: an ellipse centred a little under the figure, so the
// light falls towards what the screen asks for, and small enough to fade out
// inside the smallest window — a pool needs the darker ground around it to
// read as one. Its strength at each stop is the theme's (`--ground-glow-*`).
const GLOW = { rx: 500, ry: 370, below: 50 }
const GLOW_STOPS = [0, 0.32, 0.68, 1]

// Concentric grooves, 13px apart, from just outside the mascot to where the
// fade has thinned them out to nothing.
const FIRST = 72
const STEP = 13
const REACH = 660
const RADII = Array.from(
  { length: Math.floor((REACH - FIRST) / STEP) + 1 },
  (_, index) => FIRST + index * STEP
)
// Clear around the mascot, at full strength just past it, then thinning out:
// the rings are a texture near the figure, not a target.
const FADE: [radius: number, strength: number][] = [
  [66, 0],
  [104, 1],
  [300, 0.6],
  [REACH, 0]
]

const circles = RADII.map(radius => <circle key={radius} r={radius} />)

// What the auth ground shows around the mascot: the light pooled behind it
// and the rings raked into the ground. Each ring is a dark line with a lit
// twin a pixel under it, so it reads as a groove catching light from above
// rather than as a drawn circle.
//
// Drawn as the overflow of a 1px svg pinned to the centre of its positioned
// parent, on purpose: what an svg paints past its own box is paint only, so a
// drawing a dozen times the stage's size gives the page nothing to scroll to
// and needs no ancestor to clip it — a clip there would cut the menus that
// drop over the same ground. Painted behind everything (`-z-1`), so the ground
// under it has to isolate (AuthShell does). Static, so drawn once.
function Backdrop() {
  const id = useId().replace(/\W/g, '')
  const glow = `glow-${id}`
  const fade = `fade-${id}`
  const mask = `rings-${id}`

  return (
    <svg
      aria-hidden
      width="1"
      height="1"
      className="pointer-events-none absolute left-1/2 top-1/2 -z-1 overflow-visible"
    >
      <defs>
        <radialGradient id={glow}>
          {GLOW_STOPS.map((offset, index) => (
            <stop
              key={offset}
              offset={offset}
              stopColor="#fff"
              style={{ stopOpacity: offset === 1 ? 0 : `var(--ground-glow-${index})` }}
            />
          ))}
        </radialGradient>
        <radialGradient id={fade} gradientUnits="userSpaceOnUse" cx="0" cy="0" r={REACH}>
          {FADE.map(([radius, strength]) => (
            <stop key={radius} offset={radius / REACH} stopColor="#fff" stopOpacity={strength} />
          ))}
        </radialGradient>
        <mask
          id={mask}
          maskUnits="userSpaceOnUse"
          x={-REACH}
          y={-REACH}
          width={REACH * 2}
          height={REACH * 2}
        >
          <circle r={REACH} fill={`url(#${fade})`} />
        </mask>
      </defs>
      <ellipse cy={GLOW.below} rx={GLOW.rx} ry={GLOW.ry} fill={`url(#${glow})`} />
      <g mask={`url(#${mask})`} fill="none" strokeWidth={1}>
        <g stroke="var(--ground-ring-lit)" transform="translate(0 0.7)">
          {circles}
        </g>
        <g stroke="var(--ground-ring)" transform="translate(0 -0.5)">
          {circles}
        </g>
      </g>
    </svg>
  )
}

export default memo(Backdrop)
