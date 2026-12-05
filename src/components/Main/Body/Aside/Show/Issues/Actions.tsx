import { useTranslation } from 'react-i18next'
import type { Entry } from '@/api/types'
import { isOpenableUrl, openLink } from '@/api/openLink'
import { editEntry, editWithGenerator } from '@/store'
import { issueOf, type IssueKind } from '@/health/issues'
import { cx } from '@/utils/cx'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import { ExternalGlyph, PencilGlyph, RefreshGlyph } from '@/components/Main/icons'

// Under the words, where the name column ends (see Line), and at the edge
// where the lines fold.
const COLUMN = 'pl-42 @max-[420px]:pl-0 max-md:pl-0'

interface Props {
  /** The item's issues: what they call for decides what is offered. */
  kinds: IssueKind[]
  revealed: Entry | null
}

// What to do about it, as the item's issues call for (`Issue.fix`): a new
// password, made by the generator in the editor the way the password row's own
// Generate makes one; the editor itself, where something other than the
// password is what is wrong; and the website to change the password on — the
// one thing in the banner that waits for the reveal, offered as the website
// row offers it (only a link the opener takes). The hint is for the step
// neither can take: a password changed here is not changed there.
export default function Actions({ kinds, revealed }: Props) {
  const { t } = useTranslation()
  const website = revealed?.type === 'login' ? revealed.website : ''
  const fixes = new Set(kinds.map(kind => issueOf(kind).fix))
  const password = fixes.has('password')

  return (
    <div className={cx('mt-3.5', COLUMN)}>
      <div className="flex flex-wrap items-center gap-2">
        {password && (
          <Button size="md" testid="entry-issue-generate" onClick={editWithGenerator}>
            <RefreshGlyph />
            {t('Generate new password')}
          </Button>
        )}
        {fixes.has('edit') && (
          <Button
            size="md"
            variant={password ? 'pale' : undefined}
            testid="entry-issue-edit"
            onClick={editEntry}
          >
            <PencilGlyph />
            {t('Edit')}
          </Button>
        )}
        {isOpenableUrl(website) && (
          <Button
            size="md"
            variant="pale"
            testid="entry-issue-website"
            onClick={() => openLink(website)}
          >
            <ExternalGlyph />
            {t('Open website')}
          </Button>
        )}
      </div>
      {password && (
        <Note testid="entry-issue-hint" className="mt-2">
          {t('Changing it here doesn’t change it on the website. Update it there too.')}
        </Note>
      )}
    </div>
  )
}
