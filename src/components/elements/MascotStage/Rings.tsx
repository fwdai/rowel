import { memo } from 'react'

// Concentric grooves, 13px apart, from just outside the mascot to where the
// mask has faded them out.
const FIRST = 72
const STEP = 13
const REACH = 660
const RADII = Array.from(
  { length: Math.floor((REACH - FIRST) / STEP) + 1 },
  (_, index) => FIRST + index * STEP
)

// Clear around the mascot, at full strength just past it, then thinning out
// to nothing: the rings are a texture near the figure, not a target.
const MASK = `radial-gradient(circle at center, transparent 66px, #000 104px, rgba(0, 0, 0, 0.6) 300px, transparent ${REACH}px)`

const circles = RADII.map(radius => <circle key={radius} cx={REACH} cy={REACH} r={radius} />)

// The rings raked into the auth ground around the mascot. Each is a dark line
// with a lit twin a pixel under it, so it reads as a groove catching light
// from above rather than as a drawn circle. Centred on its positioned parent
// and painted behind it; static, so drawn once.
function Rings() {
  return (
    <svg
      aria-hidden
      width={REACH * 2}
      height={REACH * 2}
      viewBox={`0 0 ${REACH * 2} ${REACH * 2}`}
      fill="none"
      strokeWidth={1}
      className="pointer-events-none absolute left-1/2 top-1/2 -z-1 -translate-x-1/2 -translate-y-1/2"
      style={{ maskImage: MASK, WebkitMaskImage: MASK }}
    >
      <g stroke="var(--ground-ring-lit)" transform="translate(0 0.7)">
        {circles}
      </g>
      <g stroke="var(--ground-ring)" transform="translate(0 -0.5)">
        {circles}
      </g>
    </svg>
  )
}

export default memo(Rings)
