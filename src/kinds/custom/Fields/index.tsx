import type { ExtraField } from '@/api/types'
import Panel from '@/components/elements/Panel'
import { CustomFieldsField, NoteField, hasExtra, useFields } from '@/components/elements/fields'
import { rowsOf } from '@/components/elements/fields/CustomFields/extras'
import { filled } from '@/components/elements/fields/formats'
import { templateOf, wraps } from '../templates'
import WifiCode from './WifiCode'

/**
 * A custom item, in both modes: its fields are the item, so they take the
 * first card — the template's rows as it laid them out, and whatever the user
 * changed or added since — and the note a card of its own under them.
 * Reading, a card with nothing in it is left out. A Wi-Fi network offers its
 * join code between the two.
 */
export default function Fields() {
  const { entry, set } = useFields()
  const editing = !!set
  const template = templateOf(entry.template)
  const wrapped = (field: ExtraField) => wraps(template, field)

  return (
    <div className="grid gap-3">
      {(editing || hasExtra(entry)) && (
        <Panel>
          <CustomFieldsField wrapped={wrapped} />
        </Panel>
      )}
      {!editing && template?.id === 'wifi' && <WifiCode fields={rowsOf(entry.extra)} />}
      {(editing || filled(entry.note)) && (
        <Panel>
          <NoteField label="Note" />
        </Panel>
      )}
    </div>
  )
}
