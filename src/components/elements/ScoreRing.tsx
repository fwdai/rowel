import { bandOf, type Band } from '@/health/score'

interface Props {
  score: number | null
  size?: number
  testid?: string
}

const RADIUS = 13
const CIRCUMFERENCE = 2 * Math.PI * RADIUS // ~82

const INK: Record<Band, string> = {
  good: 'var(--c-good)',
  warn: 'var(--c-warn)',
  bad: 'var(--c-bad)'
}

// The 0..100 lockbox score as a ring with the number inside, its arc inked by
// the score's band. Drawn on a 36-unit grid and scaled by `size`, numeral and
// all, so it holds the same proportions from a settings row to the report.
// Inherits the current text colour so it reads correctly on any surface.
export default function ScoreRing({ score, size = 30, testid }: Props) {
  const dash = score === null ? 0 : (score / 100) * CIRCUMFERENCE

  return (
    <svg width={size} height={size} viewBox="0 0 36 36" fill="none">
      <circle cx="18" cy="18" r={RADIUS} stroke="var(--c-line2)" strokeWidth="2" />
      {score !== null && (
        <circle
          cx="18"
          cy="18"
          r={RADIUS}
          stroke={INK[bandOf(score)]}
          strokeWidth="2"
          strokeLinecap="round"
          strokeDasharray={`${dash} ${CIRCUMFERENCE}`}
          transform="rotate(-90 18 18)"
        />
      )}
      <text
        data-testid={testid}
        x="18"
        y="21.5"
        textAnchor="middle"
        fontSize="9"
        fontWeight="600"
        fill="currentColor"
        className="tabular-nums"
      >
        {score === null ? '—' : score}
      </text>
    </svg>
  )
}
