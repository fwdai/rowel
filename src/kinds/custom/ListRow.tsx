import Row, { type ContentProps } from '@/components/Main/Body/List/Item/Row'
import TemplateGlyph from './TemplateGlyph'
import { listSubtitle, tintOf } from './meta'

export default function ListRow({ entry, flag }: ContentProps) {
  return (
    <Row
      glyph={<TemplateGlyph template={entry.template} size={16} />}
      tint={tintOf(entry.template)}
      title={entry.title}
      sub={listSubtitle(entry)}
      flag={flag}
    />
  )
}
