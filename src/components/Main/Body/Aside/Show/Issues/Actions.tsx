import { useTranslation } from 'react-i18next'
import type { Entry } from '@/api/types'
import { isOpenableUrl, openLink } from '@/api/openLink'
import { editWithGenerator } from '@/store'
import { cx } from '@/utils/cx'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import { ExternalGlyph, RefreshGlyph } from '@/components/Main/icons'

// Under the words, where the name column ends (see Line), and at the edge
// where the lines fold.
const COLUMN = 'pl-42 @max-[420px]:pl-0 max-md:pl-0'

// What to do about it: a new password, made by the generator in the editor
// the way the password row's own Generate makes one, and the website to change
// it on — the one thing in the banner that waits for the reveal, offered as
// the website row offers it (only a link the opener takes). The hint is for
// the step neither can take: a password changed here is not changed there.
export default function Actions({ revealed }: { revealed: Entry | null }) {
  const { t } = useTranslation()
  const website = revealed?.type === 'login' ? revealed.website : ''

  return (
    <div className={cx('mt-3.5', COLUMN)}>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="md" testid="entry-issue-generate" onClick={editWithGenerator}>
          <RefreshGlyph />
          {t('Generate new password')}
        </Button>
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
      <Note testid="entry-issue-hint" className="mt-2">
        {t('Change it on the website first, then save the new one here.')}
      </Note>
    </div>
  )
}
