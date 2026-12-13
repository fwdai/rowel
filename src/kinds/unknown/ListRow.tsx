import { FileGlyph } from '@/components/Main/icons'
import Row, { type ContentProps } from '@/components/Main/Body/List/Item/Row'

// The title on the neutral tile: nothing the row carries says more about an
// item of a kind this build does not know.
export default function ListRow({ entry, flag }: ContentProps) {
  return <Row glyph={<FileGlyph size={16} />} title={entry.title} flag={flag} />
}
