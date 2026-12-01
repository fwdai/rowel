import type { CSSProperties } from 'react'
import { cx } from '@/utils/cx'

// Four fields of light, one to a corner, so the centre column stays clean.
// The first two are colours the screen already owns — the indigo of the
// passphrase field top left, the rose of the fingerprint bottom right — and
// the other two sit between them in hue. Each drifts on a period of its own,
// so the four never fall into step.
const FIELDS = [
  {
    ink: 'var(--aurora-1)',
    place: 'left-[8%] top-[2%] h-[92vmax] w-[92vmax]',
    drift: 'animate-[aurora-a_38s_ease-in-out_infinite]'
  },
  {
    ink: 'var(--aurora-2)',
    place: 'left-[95%] top-[94%] h-[86vmax] w-[86vmax]',
    drift: 'animate-[aurora-b_46s_ease-in-out_infinite]'
  },
  {
    ink: 'var(--aurora-3)',
    place: 'left-[94%] top-[-2%] h-[64vmax] w-[64vmax]',
    drift: 'animate-[aurora-c_54s_ease-in-out_infinite]'
  },
  {
    ink: 'var(--aurora-4)',
    place: 'left-[2%] top-[100%] h-[62vmax] w-[62vmax]',
    drift: 'animate-[aurora-b_62s_ease-in-out_infinite]'
  }
]

// Soft colour drifting behind a screen: the auth ground's aurora. A layer of
// its own that fills its positioned parent and clips what it draws, so the
// fields can run off every edge without giving the page anything to scroll
// to. Painted behind everything (`-z-1`); the parent has to isolate.
//
// The fields are plain radial gradients moved by a transform, not blurred
// shapes: the softness is in the gradient, so the motion stays on the
// compositor and costs next to nothing to keep running.
export default function Aurora() {
  return (
    <div aria-hidden className="pointer-events-none absolute inset-0 -z-1 overflow-hidden">
      {FIELDS.map(field => (
        <div
          key={field.ink}
          className={cx('aurora-field absolute -translate-1/2', field.place, field.drift)}
          style={{ '--field': field.ink } as CSSProperties}
        />
      ))}
    </div>
  )
}
