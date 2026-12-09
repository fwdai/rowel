import { useTranslation } from 'react-i18next'
import type { Website } from '@/api/types'
import { isOpenableUrl, openLink } from '@/api/openLink'
import { useFavicon } from '@/hooks/useFavicon'
import { cx } from '@/utils/cx'
import { ExternalGlyph, GlobeGlyph, TrashGlyph } from '../../../Main/icons'
import IconButton from '../../IconButton'
import { verbatimInput } from '../../inputProps'
import { META, VALUE_LINE } from '../../tokens'
import CopyValue from '../CopyValue'
import { hostOf, normalizeUrl } from '../formats'
import FieldRow from '../Row'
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

// The value line at the fixed rows' tiers (see Field): 13px on the desktop,
// 16px on the phone.
const INK = cx(VALUE_LINE, 'text-base max-md:text-lg')

/**
 * One website of a login, in the URL row's geometry and face (see
 * `UrlField`): the site's favicon in the sigil slot, the address, and its
 * controls in the rail. The first row answers to the names the single
 * website row always had (`website`, `entry-value-website`), so a login on
 * one website reads and edits as it did.
 *
 * Reading, the address is the copy control and the rail opens it; a website
 * filled anywhere but under the default rule says so in a quiet note after
 * the address. Editing, the address is typed into the row's underlined box,
 * which gains its scheme when left, and the rail holds the rule and, while
 * the login has another website, the remove.
 */
export default function WebsiteRow({ website, index, onChange, onRemove, autoFocus }: Props) {
  const { t } = useTranslation()
  const { url } = website
  const icon = useFavicon(hostOf(url) || undefined)
  const name = index === 0 ? 'website' : `website-${index}`
  const note = ruleOf(website.match)?.note

  const prefix = icon ? (
    <img src={icon} alt="" className="h-4 w-4 rounded-sm object-cover" />
  ) : (
    <GlobeGlyph size={14} />
  )

  if (!onChange)
    return (
      <FieldRow
        label="Website"
        prefix={prefix}
        actions={
          // Offered only for a link the OS opener will actually take
          // (http/https), so there is no button that answers a click by
          // doing nothing.
          isOpenableUrl(url) ? (
            <IconButton title={t('Open')} onClick={() => openLink(url)}>
              <ExternalGlyph />
            </IconButton>
          ) : undefined
        }
      >
        {() => (
          <span className="flex min-w-0 items-baseline gap-1.5">
            <CopyValue
              value={url}
              label={`${t('Website')} · ${t('Copy')}`}
              testid={`entry-value-${name}`}
              className={cx(INK, 'text-text')}
            >
              {url}
            </CopyValue>
            {note && (
              <span
                data-testid={`website-note-${index}`}
                className={cx('flex-none whitespace-nowrap max-md:text-sm', META)}
              >
                {t(note)}
              </span>
            )}
          </span>
        )}
      </FieldRow>
    )

  return (
    <FieldRow
      label="Website"
      prefix={prefix}
      actions={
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
      }
    >
      {id => (
        <input
          id={id}
          name={name}
          type="text"
          value={url}
          placeholder="example.com"
          autoFocus={autoFocus}
          {...verbatimInput}
          onChange={event => onChange({ ...website, url: event.target.value })}
          onBlur={() => onChange({ ...website, url: normalizeUrl(url) })}
          className={cx(
            INK,
            'w-full border-b border-line2 bg-transparent text-text outline-none transition-colors placeholder:text-text2 focus:border-accent-line'
          )}
        />
      )}
    </FieldRow>
  )
}
