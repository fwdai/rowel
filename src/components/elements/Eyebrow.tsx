import type { ReactNode } from 'react'
import { cx } from '@/utils/cx'

type Tone = 'muted' | 'warn' | 'bad'

const TONES: Record<Tone, string> = {
  muted: 'text-text2',
  warn: 'text-warn',
  bad: 'text-bad'
}

interface Props {
  children: ReactNode
  tone?: Tone
  // Something is in flight: a light band shimmers through the text.
  busy?: boolean
  testid?: string
}

// Small, uppercase, widely spaced status line, pressed into the auth ground.
// Shared by every auth screen (lock / setup / restore) as its eyebrow; the
// tone alone carries state.
export default function Eyebrow({
  children,
  tone = 'muted',
  busy,
  testid
}: Props) {
  const text = TONES[tone]

  return (
    <div className="flex items-center justify-center text-xs leading-[14px] font-medium tracking-[0.2em] uppercase">
      {/* The shimmer gradient IS the ink — the solid ink class would paint
          over it (color beats background-clip), so they're exclusive. The
          pressed edge goes with the solid ink: a text shadow is painted over
          a clipped background, and would sit on the shimmer. */}
      <span data-testid={testid} className={busy ? 'shimmer-text' : cx(text, 'text-shadow-press')}>
        {children}
      </span>
    </div>
  )
}
