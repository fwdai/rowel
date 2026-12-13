import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ExtraField } from '@/api/types'
import { isOpenableUrl, openLink } from '@/api/openLink'
import { cx } from '@/utils/cx'
import { ExternalGlyph, EyeGlyph, EyeOffGlyph, TrashGlyph } from '../../../../Main/icons'
import IconButton from '../../../IconButton'
import { verbatimInput } from '../../../inputProps'
import { ROW_HAIRLINE, ROW_LABEL } from '../../../tokens'
import {
  PHONE,
  PHONE_LABEL,
  PHONE_RAIL,
  PHONE_SIGIL,
  PHONE_VALUE,
  RAIL,
  ROW_PAD,
  STACK,
  STACK_LABEL,
  STACK_RAIL,
  STACK_SIGIL
} from '../../Row'
import { shownType } from '../types'
import Editor from './Editor'
import { BOX } from './ink'
import Reader from './Reader'
import Sigil from './Sigil'
import TypeMenu from './TypeMenu'

interface Props {
  field: ExtraField
  /** Position in the list: what the inputs are named and tested by. */
  index: number
  /** Editing only: writes this row back to the draft. */
  onChange?: (next: ExtraField) => void
  onRemove?: () => void
  /** Enter in the value box appends a row; offered only on the last one. */
  onAppend?: () => void
  /** A row just added takes the caret, so "Add field" is followed by typing. */
  autoFocus?: boolean
  /** A secret its template edits and shows on several lines (a recovery phrase). */
  wrapped?: boolean
}

/*
 * The editor's rail: the fixed rows' 60px two-slot rail on the desktop, and
 * on the phone the same two controls at a compact 32px with 16px glyphs —
 * two of the rail's 44px blocks side by side were a toolbar, and took 88px
 * off the value — pulled 8px into the row's padding so the glyphs sit near
 * the card's edge as the fixed rows' do. Each control still answers to a
 * 44px finger: the slop (`EDIT_CONTROL`'s `before`) reaches 6px past the box.
 * `STACK_RAIL` is not taken: it is what grows a rail's buttons to 44px.
 */
const EDIT_RAIL =
  'flex w-[60px] flex-none items-center justify-end gap-1 @max-[420px]:w-auto max-md:col-start-2 max-md:row-span-2 max-md:row-start-1 max-md:-mr-2 max-md:w-auto max-md:self-center max-md:[&_svg]:size-4'
const EDIT_CONTROL =
  "relative max-md:h-8 max-md:w-8 max-md:before:absolute max-md:before:-inset-1.5 max-md:before:content-['']"

// One label/value pair, in the detail row's geometry: the label takes the w-32
// label column the fixed rows use, the sigil slot what the type wears there
// (a URL's favicon, an address's @), the value the rest, the rail the
// controls. Reading, the value is the copy control like any other's; editing,
// the label is typed too — it is the user's word for this field, not a
// translated one — in the fixed labels' face and ink, so the row still reads
// as a row. On the phone, where the label is the caption over the value, it
// has no underline at all, and "Field name" in its place is what says it is
// still to be filled.
//
// The editor's two controls are glyphs alone in the rail — the type menu and
// remove — as every control in every rail is: no words, so nothing shifts
// when the type changes, and nothing under the value to make the row taller.
// Reading, the rail holds what the type adds: a secret's eye, a link's open.
//
// In a narrow container the row folds label-over-value as the fixed rows do,
// and on the phone it takes their grid (see FieldRow for both).
export default function CustomFieldRow({
  field,
  index,
  onChange,
  onRemove,
  onAppend,
  autoFocus,
  wrapped
}: Props) {
  const { t } = useTranslation()
  const editing = !!onChange
  const [revealed, setRevealed] = useState(false)
  const type = shownType(field)
  const masked = type === 'secret' && (editing || !revealed)
  const block = type === 'multiline' || (type === 'secret' && !!wrapped)

  return (
    <div
      className={cx(
        'group flex items-center gap-3',
        ROW_PAD,
        STACK,
        PHONE,
        !editing && ROW_HAIRLINE
      )}
    >
      {onChange ? (
        <input
          name={`extra-label-${index}`}
          value={field.label}
          aria-label={t('Label')}
          placeholder={t('Field name')}
          maxLength={60}
          autoFocus={autoFocus}
          {...verbatimInput}
          onChange={event => onChange({ ...field, label: event.target.value })}
          className={cx(
            'w-32 flex-none placeholder:text-text2 max-md:border-b-0',
            ROW_LABEL,
            BOX,
            STACK_LABEL,
            PHONE_LABEL
          )}
        />
      ) : (
        <span
          data-testid={`entry-extra-label-${index}`}
          className={cx('w-32 flex-none truncate', ROW_LABEL, STACK_LABEL, PHONE_LABEL)}
        >
          {field.label}
        </span>
      )}
      {/* The fixed rows' sigil slot (see FieldRow), held open so these values
          start where the rows above them do. */}
      <span
        className={cx(
          'grid w-4 flex-none place-items-center text-text3',
          STACK_SIGIL,
          PHONE_SIGIL
        )}
      >
        <Sigil type={type} value={field.value} />
      </span>

      <div className={cx('min-w-0 flex-1', PHONE_VALUE)}>
        {onChange ? (
          <Editor
            field={field}
            type={type}
            index={index}
            masked={masked}
            block={block}
            onChange={onChange}
            onAppend={onAppend}
          />
        ) : (
          <Reader field={field} type={type} index={index} masked={masked} block={block} />
        )}
      </div>

      {onChange ? (
        <div className={EDIT_RAIL}>
          <TypeMenu field={field} index={index} onChange={onChange} className={EDIT_CONTROL} />
          <IconButton
            title={t('Remove field')}
            testid={`remove-extra-${index}`}
            onClick={onRemove}
            className={EDIT_CONTROL}
          >
            <TrashGlyph />
          </IconButton>
        </div>
      ) : (
        <div className={cx(RAIL, STACK_RAIL, PHONE_RAIL)}>
          {type === 'secret' && (
            <IconButton
              title={revealed ? t('Hide') : t('Reveal')}
              active={revealed}
              testid={`reveal-extra-${index}`}
              onClick={() => setRevealed(!revealed)}
            >
              {revealed ? <EyeOffGlyph /> : <EyeGlyph />}
            </IconButton>
          )}
          {type === 'url' && isOpenableUrl(field.value) && (
            <IconButton
              title={t('Open')}
              testid={`open-extra-${index}`}
              onClick={() => openLink(field.value)}
            >
              <ExternalGlyph />
            </IconButton>
          )}
        </div>
      )}
    </div>
  )
}
