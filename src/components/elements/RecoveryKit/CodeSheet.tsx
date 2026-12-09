import { useTranslation } from 'react-i18next'
import { useDates } from '@/hooks/useDates'
import { cx } from '@/utils/cx'
import { HERO_WASH } from '../tokens'
import { ShieldGlyph } from '@/components/Main/icons'

interface Props {
  /** Six groups of five, dash-separated, as Rust shows it. */
  code: string
  createdAt: number
  /** The group (1 to 6) a later step asks for, lit so it is easy to find. */
  marked?: number
}

/**
 * The kit itself, drawn as the sheet it is meant to become: a card with the
 * app's name and the date in its head, and the code below in six numbered
 * cells, large and monospaced, so it can be copied out by hand without losing
 * a place. Nothing on it is a control; the actions sit under it.
 */
export default function CodeSheet({ code, createdAt, marked }: Props) {
  const { t } = useTranslation()
  const { shortDate } = useDates()
  const groups = code.split('-')

  return (
    <div
      data-testid="recovery-kit-sheet"
      className={cx(
        'rounded-xl border border-line bg-card px-5 pt-4 pb-5 shadow-card',
        HERO_WASH
      )}
    >
      <div className="flex items-center gap-2.5">
        <span className="grid h-7 w-7 flex-none place-items-center rounded-sm bg-accent-soft text-accent">
          <ShieldGlyph size={14} />
        </span>
        <span className="text-sm font-semibold tracking-display text-text">
          {t('{{appName}} recovery kit')}
        </span>
        <span data-testid="recovery-kit-date" className="ml-auto text-sm text-text2">
          {shortDate(createdAt)}
        </span>
      </div>
      <ol
        data-testid="recovery-kit-code"
        aria-label={t('Recovery code')}
        className="mt-4 grid grid-cols-3 gap-2 max-[420px]:grid-cols-2"
      >
        {groups.map((group, index) => (
          <li
            key={index}
            data-testid={`recovery-kit-group-${index + 1}`}
            className={cx(
              'relative rounded-md border bg-field px-2 pt-4 pb-2 text-center',
              marked === index + 1 ? 'border-accent ring-[3px] ring-accent-soft' : 'border-line2'
            )}
          >
            <span className="absolute top-1 left-2 text-xs font-medium text-text2 tabular-nums">
              {index + 1}
            </span>
            <span className="font-mono text-xl font-semibold tracking-[0.12em] text-text select-text">
              {group}
            </span>
          </li>
        ))}
      </ol>
    </div>
  )
}
