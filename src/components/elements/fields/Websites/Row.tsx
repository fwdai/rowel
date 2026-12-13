import { useTranslation } from 'react-i18next'
import type { Website } from '@/api/types'
import { TrashGlyph } from '../../../Main/icons'
import IconButton from '../../IconButton'
import { FieldsProvider, useFields } from '../context'
import UrlField from '../UrlField'
import RuleMenu from './RuleMenu'
import { ruleOf } from './rules'

interface Props {
  website: Website
  /** Position in the list: the first is the login's own `website`. */
  index: number
  /** Editing only: writes this row back to the list. */
  onChange?: (next: Website) => void
  /** Editing only, and only while there is another row to keep. */
  onRemove?: () => void
  /** A row just added takes the caret, so "Add website" is followed by typing. */
  autoFocus?: boolean
}

/**
 * One website of a login: the URL row every other URL is (`UrlField`), drawn
 * over this row's address instead of a draft key, so it reads, copies, opens
 * and is typed into as that row is. The first row answers to the names the
 * single website row always had (`website`, `entry-value-website`), so a
 * login on one website reads and edits as it did.
 *
 * What a website adds to a URL is its rule. Reading, one not under the
 * default says so in the gloss after the address. Editing, the rail holds
 * the rule and, while the login has another website, the remove.
 */
export default function WebsiteRow({ website, index, onChange, onRemove, autoFocus }: Props) {
  const { t } = useTranslation()
  const { attempted } = useFields()
  const name = index === 0 ? 'website' : `website-${index}`
  const note = ruleOf(website.match)?.note

  return (
    <FieldsProvider
      value={{
        entry: { type: 'login', title: '', [name]: website.url },
        set: onChange
          ? (_, url) => {
              if (typeof url === 'string') onChange({ ...website, url })
            }
          : null,
        attempted
      }}
    >
      <UrlField
        name={name}
        autoFocus={autoFocus}
        suffix={() => note && t(note)}
        actions={
          onChange && (
            <>
              <RuleMenu
                match={website.match}
                index={index}
                onChange={match => onChange({ ...website, match })}
              />
              {onRemove && (
                <IconButton
                  title={t('Remove website')}
                  testid={`remove-website-${index}`}
                  onClick={onRemove}
                >
                  <TrashGlyph />
                </IconButton>
              )}
            </>
          )
        }
      />
    </FieldsProvider>
  )
}
