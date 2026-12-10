import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { describeError } from '@/api/errors'
import { addCheckedFolder, removeCheckedFolder, usePrefs } from '@/store'
import { tildify } from '@/utils/tildify'
import { cx } from '@/utils/cx'
import IconButton from '@/components/elements/IconButton'
import Note from '@/components/elements/Note'
import { CloseGlyph, FolderGlyph, PlusGlyph } from '../../../icons'
import { CARD_ACTION } from '../IssueCard'

/**
 * The folders a check walks for `.env` files, unfolded under the card's
 * verbs: what is checked, each folder with a way to take it off, and Add
 * folder, which asks in the system's own dialog. A change checks again.
 */
export default function Folders({ id, home }: { id: string; home: string | undefined }) {
  const { t } = useTranslation()
  const folders = usePrefs(state => state.scanFolders)
  const [error, setError] = useState<string | null>(null)

  const act = (change: () => Promise<void>) => {
    setError(null)
    change().catch(reason => setError(describeError(reason)))
  }

  return (
    <div id={id} data-testid="health-plaintext-folder-list" className="mt-3">
      <Note>
        {t(
          '{{appName}} looks for .env files in these folders, and for keys and tokens in ~/.ssh, ~/.aws, ~/.npmrc and ~/.netrc.'
        )}
      </Note>
      {folders.length > 0 && (
        <ul className="mt-2">
          {folders.map(folder => (
            <li key={folder} data-testid="health-plaintext-folder" className="flex items-center gap-2">
              <FolderGlyph className="flex-none text-text3" />
              <span className="min-w-0 flex-1 truncate font-mono text-sm text-text">
                {tildify(folder, home)}
              </span>
              <IconButton
                title={t('Remove')}
                muted
                testid="health-plaintext-folder-remove"
                onClick={() => act(() => removeCheckedFolder(folder))}
              >
                <CloseGlyph />
              </IconButton>
            </li>
          ))}
        </ul>
      )}
      <button
        type="button"
        data-testid="health-plaintext-folder-add"
        onClick={() => act(addCheckedFolder)}
        className={cx(CARD_ACTION, 'mt-2')}
      >
        <PlusGlyph size={12} />
        {t('Add folder')}
      </button>
      {error && (
        <Note tone="bad" testid="health-plaintext-folder-error" className="mt-1">
          {error}
        </Note>
      )}
    </div>
  )
}
