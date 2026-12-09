import { useTranslation } from 'react-i18next'
import Kbd from '@/components/elements/Kbd'
import { CheckGlyph } from '@/components/Main/icons'
import { META } from '@/components/elements/tokens'
import { cx } from '@/utils/cx'

export interface Hint {
  keys: string
  label: string
}

interface Props {
  hints: Hint[]
  /**
   * A word on what just happened (a copy landed, or had nothing to copy), in
   * place of the hints while it is up. Read out as it appears.
   */
  note?: { text: string; tone: 'good' | 'muted' } | null
}

// The quick window's bottom line: the keys that do something here, or, for a
// moment, what the last one did.
export default function Footer({ hints, note }: Props) {
  const { t } = useTranslation()
  return (
    <div
      className="flex h-9 flex-none items-center gap-4 border-t border-line bg-app/40 px-4"
      data-testid="quick-footer"
    >
      <div role="status" aria-live="polite" className="contents">
        {note && (
          <span
            data-testid="quick-note"
            className={cx(
              'flex animate-fade items-center gap-1.5 text-sm font-medium',
              note.tone === 'good' ? 'text-good' : 'text-text2'
            )}
          >
            {note.tone === 'good' && <CheckGlyph size={13} />}
            {note.text}
          </span>
        )}
      </div>
      {!note && (
        <ul aria-label={t('Keyboard shortcuts')} className="flex min-w-0 items-center gap-4">
          {hints.map(hint => (
            <li key={hint.keys} className={cx('flex flex-none items-center gap-1.5', META)}>
              <Kbd>{hint.keys}</Kbd>
              {hint.label}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
