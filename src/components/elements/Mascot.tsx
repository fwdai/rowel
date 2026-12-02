import { memo } from 'react'
import { cx } from '@/utils/cx'
import { useTween } from '@/hooks/useTween'
import AsteriskBody from './Asterisk'
import { smileEye } from './mascotEyes'

export type MascotState = 'idle' | 'typing' | 'checking' | 'success' | 'error'

interface Props {
  state?: MascotState
  // Where the eyes look horizontally, -1 (left) .. 1 (right). The lock screen
  // maps the passphrase caret position onto this so the mascot reads along.
  gaze?: number
  // How pleased it is, 0 .. 1. The open eyes smile as this rises — from round,
  // through a dome, to the arch with a soft underside that emoji use (😊) —
  // so the first run can brighten it a notch per step. Success and error keep
  // their own eyes regardless.
  joy?: number
  // Body color. The brand ink by default (shared with the rail mark, themed in
  // theme.css); a vault-personalization setting will feed this eventually.
  color?: string
  size?: number
  // Hover in place between reactions, over a shadow of its own that narrows
  // and fades as it rises. The shadow hangs just under the figure's box, in
  // the gap to whatever follows, so the figure takes no more room for it.
  float?: boolean
}

const BRAND_INK = 'var(--c-brand)'
// Eyes and expression strokes: paper on ink, so they flip with the theme too.
const EYE = 'var(--c-brand-eye)'

// The two open eyes: centre and half-width. Height varies with the state.
const LEFT_EYE = { cx: 27.6, cy: 27.4 }
const RIGHT_EYE = { cx: 37.2, cy: 26.8 }
const EYE_RX = 3.5

// The Rowel mascot: the brand asterisk (a secret value, redacted) with eyes.
// It blinks every once in a while, follows typing with its gaze, cheers when
// the vault opens and shakes its head at a bad passphrase; where asked to
// (`float`) it also hovers, and elsewhere it sits still.
// Memoized: the filtered SVG is the priciest thing on the lock screen, and
// most parent re-renders (keystrokes past the gaze sweep) don't change it.
function Mascot({
  state = 'idle',
  gaze = 0,
  joy = 0,
  color = BRAND_INK,
  size = 96,
  float = false
}: Props) {
  const ok = state === 'success'
  const bad = state === 'error'
  const typing = state === 'typing'
  // Verifying the passphrase: eyes narrow in concentration, gaze straight.
  const checking = state === 'checking'

  // Graphite (or the configured color) while idle and typing; the body only
  // tints for the verdict, then the eye shapes carry the expression.
  const fill = ok ? 'var(--c-good)' : bad ? 'var(--c-bad)' : color
  const bodyAnim = ok
    ? 'animate-[cheer_780ms_var(--ease-swift)_both]'
    : bad
      ? 'animate-[deny_540ms_ease_both]'
      : float
        ? 'origin-[50%_60%] animate-[float_5.2s_ease-in-out_infinite]'
        : undefined

  // Eyes track the caret while typing, dip slightly toward the field, and
  // snap back to center for a reaction or while concentrating.
  const gazeX = ok || bad || checking ? 0 : Math.max(-1, Math.min(1, gaze)) * 3
  const gazeY = checking ? 1.5 : typing ? 2.5 : 0
  const eyeRy = checking ? 3 : typing ? 4.3 : 5
  // The smile eases from one level to the next rather than snapping, so a
  // step forward is seen to brighten it.
  const cheer = useTween(Math.max(0, Math.min(1, joy)), 360)

  const figure = (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      aria-hidden
      data-testid="lock-mascot"
      data-state={state}
      data-joy={joy}
      className={bodyAnim}
    >
      <AsteriskBody style={{ fill, transition: 'fill 300ms ease' }} />

      <g
        style={{
          transform: `translate(${gazeX}px, ${gazeY}px)`,
          transition: 'transform 500ms cubic-bezier(0.2, 0.85, 0.25, 1)'
        }}
      >
        <g
          style={{ transformOrigin: '32px 27px' }}
          className={
            ok || bad ? undefined : 'animate-[blink_6.8s_ease-in-out_infinite]'
          }
        >
          {/* Open eyes (idle / typing), smiling to the degree of `joy` */}
          <g
            style={{ opacity: ok || bad ? 0 : 1, transition: 'opacity 190ms ease' }}
            fill={EYE}
          >
            <path d={smileEye(LEFT_EYE.cx, LEFT_EYE.cy, EYE_RX, eyeRy, cheer)} />
            <path d={smileEye(RIGHT_EYE.cx, RIGHT_EYE.cy, EYE_RX, eyeRy, cheer)} />
          </g>
          {/* Happy arcs (success) */}
          <g
            style={{ opacity: ok ? 1 : 0, transition: 'opacity 190ms ease' }}
            stroke={EYE}
            strokeWidth="2.6"
            strokeLinecap="round"
            fill="none"
          >
            <path d="M24.4 28.4c1.2-2.9 5.2-2.9 6.4 0" />
            <path d="M34 27.8c1.2-2.9 5.2-2.9 6.4 0" />
          </g>
          {/* Sad arcs (error) */}
          <g
            style={{ opacity: bad ? 1 : 0, transition: 'opacity 190ms ease' }}
            stroke={EYE}
            strokeWidth="2.6"
            strokeLinecap="round"
            fill="none"
          >
            <path d="M24.4 26.2c1.2 2.9 5.2 2.9 6.4 0" />
            <path d="M34 25.6c1.2 2.9 5.2 2.9 6.4 0" />
          </g>
        </g>
      </g>
    </svg>
  )
  if (!float) return figure

  return (
    <div className="relative" style={{ width: size, height: size }}>
      {figure}
      <div
        aria-hidden
        className={cx(
          'pointer-events-none absolute left-1/2 rounded-[50%] bg-mascot-shadow',
          // In step with the hover; still while the figure reacts.
          !ok && !bad && 'animate-[float-shadow_5.2s_ease-in-out_infinite]'
        )}
        style={{
          top: size * 1.03,
          width: size * 0.58,
          height: size * 0.08,
          marginLeft: size * -0.29
        }}
      />
    </div>
  )
}

export default memo(Mascot)
