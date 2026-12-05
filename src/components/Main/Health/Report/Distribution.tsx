import { useTranslation } from 'react-i18next'
import type { TKey } from '@/i18n'
import type { Band } from '@/health/score'
import { META } from '@/components/elements/tokens'

// The three bands, in the order they run along the bar. The middle one names
// the warning-toned issues (see ISSUES) together; an entry is counted once,
// under its worst issue, so a breached password that is also weak is only
// breached here.
const BANDS: { band: Band; label: TKey; fill: string }[] = [
  { band: 'good', label: 'Healthy', fill: 'bg-good' },
  { band: 'warn', label: 'Reused or weak', fill: 'bg-warn' },
  { band: 'bad', label: 'Breached', fill: 'bg-bad' }
]

// Every password in the lockbox as one slim bar, split by how it stands, with
// the counts spelled out under it. The legend is the bar's text: the bar
// itself is a picture of it and is hidden from a screen reader. `null` while
// the audit is out: the empty track and no counts, at the same height.
// `unchecked` while breach monitoring is off: no breach was looked for, so
// none is counted as found.
export default function Distribution({
  bands,
  unchecked = false
}: {
  bands: Record<Band, number> | null
  unchecked?: boolean
}) {
  const { t } = useTranslation()
  const figure = (band: Band) => (!bands || (band === 'bad' && unchecked) ? '—' : bands[band])

  return (
    <div data-testid="health-distribution">
      <div aria-hidden className="flex h-1.5 gap-0.5 overflow-hidden rounded-full bg-line2">
        {bands &&
          BANDS.filter(({ band }) => bands[band] > 0).map(({ band, fill }) => (
            <span key={band} className={fill} style={{ flex: `${bands[band]} 1 0` }} />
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
            <span className="font-medium text-text">{figure(band)}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
