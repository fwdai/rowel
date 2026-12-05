import { useTranslation } from 'react-i18next'
import type { TKey } from '@/i18n'
import { ISSUES, type Tone } from '@/health/issues'
import type { Band, Figure } from '@/health/score'
import { META } from '@/components/elements/tokens'

// A toned band's name comes from ISSUES, never from a list of issue names kept
// here: the one issue of that tone where there is one, and the tone's own
// word where there are several.
const labelOf = (tone: Tone, several: TKey): TKey => {
  const issues = ISSUES.filter(issue => issue.tone === tone)
  return issues.length === 1 ? issues[0].title : several
}

// The three bands, in the order they run along the bar. An entry is counted
// once, under its worst issue, so a breached password that is also weak is
// only in the last band here.
const BANDS: { band: Band; label: TKey; fill: string }[] = [
  { band: 'good', label: 'Healthy', fill: 'bg-good' },
  { band: 'warn', label: labelOf('warn', 'Needs attention'), fill: 'bg-warn' },
  { band: 'bad', label: labelOf('bad', 'At risk'), fill: 'bg-bad' }
]

// Every password in the lockbox as one slim bar, split by how it stands, with
// the counts spelled out under it. The legend is the bar's text: the bar
// itself is a picture of it and is hidden from a screen reader. `null` while
// the audit is out: the empty track and no counts, at the same height. A band
// the audit has no figure for (see `distribution`) is a dash, and no length.
export default function Distribution({ bands }: { bands: Record<Band, Figure> | null }) {
  const { t } = useTranslation()
  const size = (band: Band) => bands?.[band] ?? 0

  return (
    <div data-testid="health-distribution">
      <div aria-hidden className="flex h-1.5 gap-0.5 overflow-hidden rounded-full bg-line2">
        {BANDS.filter(({ band }) => size(band) > 0).map(({ band, fill }) => (
          <span key={band} className={fill} style={{ flex: `${size(band)} 1 0` }} />
        ))}
      </div>
      <ul className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1">
        {BANDS.map(({ band, label, fill }) => (
          <li
            key={band}
            data-testid={`health-distribution-${band}`}
            className={`flex items-center gap-1.5 ${META}`}
          >
            <span aria-hidden className={`h-1.5 w-1.5 flex-none rounded-full ${fill}`} />
            {t(label)}{' '}
            <span className="font-medium text-text">{bands?.[band] ?? '—'}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
