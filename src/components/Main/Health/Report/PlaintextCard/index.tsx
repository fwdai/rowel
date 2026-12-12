import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { checkPlaintext, usePlaintext, usePrefs } from '@/store'
import { useDisclosure } from '@/hooks/useDisclosure'
import { cx } from '@/utils/cx'
import { CARD } from '@/components/elements/tokens'
import IconButton from '@/components/elements/IconButton'
import Note from '@/components/elements/Note'
import { ArrowRightGlyph, LaptopGlyph, RefreshGlyph } from '../../../icons'
import { useReview } from '../../review'
import { CARD_ACTION } from '../IssueCard'
import Folders from './Folders'

/**
 * Secrets kept in plain text in files on this computer: one card of its own
 * between the score and the issues, since it is about files rather than any
 * item, and the score leaves it out. How the last check stands in one line,
 * the way to the files it found (the Health list under "On this computer"),
 * the folders it walks, and Check again. Health opening checks on its own
 * once a session, when there are folders to check; after that the last
 * answer stands until one is asked for. Desktop only; the report leaves it
 * out on a phone.
 */
export default function PlaintextCard() {
  const { t } = useTranslation()
  const review = useReview()
  const folders = useDisclosure()
  const scan = usePlaintext(state => state.scan)
  const checking = usePlaintext(state => state.checking)
  const error = usePlaintext(state => state.error)

  useEffect(() => {
    const { scan, checking } = usePlaintext.getState()
    if (!scan && !checking && usePrefs.getState().scanFolders.length > 0) void checkPlaintext()
  }, [])

  const count = scan?.findings.length ?? 0
  const line = scan
    ? count > 0
      ? t('{{count}} files keep secrets in plain text', { count })
      : t('Nothing found')
    : checking
      ? t('Checking…')
      : t('Not checked yet')

  return (
    <div data-testid="health-plaintext" className={cx(CARD, 'mt-6 max-md:mt-5')}>
      <div className="flex items-start gap-3.5 px-5 py-4">
        <span
          className={cx(
            'grid h-8 w-8 flex-none place-items-center rounded-sm bg-tile',
            count > 0 ? 'text-warn' : 'text-text2'
          )}
        >
          <LaptopGlyph size={16} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-base font-semibold text-text">{t('On this computer')}</div>
          <p data-testid="health-plaintext-state" className="mt-0.5 text-base text-text2">
            {line}
          </p>
          {error && (
            <Note tone="bad" testid="health-plaintext-error" className="mt-1">
              {error}
            </Note>
          )}
          <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5">
            {count > 0 && (
              <button
                type="button"
                data-testid="health-plaintext-review"
                onClick={() => review('files')}
                className={CARD_ACTION}
              >
                {t('Review')}
                <ArrowRightGlyph size={12} />
              </button>
            )}
            <button
              type="button"
              data-testid="health-plaintext-folders"
              {...folders.toggle}
              className={CARD_ACTION}
            >
              {t('Folders to check')}
            </button>
          </div>
          {folders.open && <Folders id={folders.id} home={scan?.home} />}
        </div>
        <IconButton
          title={scan ? t('Check again') : t('Check now')}
          testid="health-plaintext-check"
          onClick={() => {
            if (!checking) void checkPlaintext()
          }}
        >
          <RefreshGlyph className={cx(checking && 'animate-spin')} />
        </IconButton>
      </div>
    </div>
  )
}
