import type { Website } from '@/api/types'
import { FieldsProvider, UrlField, useFields } from '@/components/elements/fields'

const isWebsite = (value: unknown): value is Website =>
  typeof value === 'object' && value !== null && 'url' in value

// A login's websites past the first, which the `website` row above shows: one
// read row each, under the same label. Reading only — nothing here edits the
// list, and the core keeps it through a save of the row above.
export default function OtherWebsites() {
  const { entry, set } = useFields()
  if (set || !Array.isArray(entry.websites)) return null

  return entry.websites
    .filter(isWebsite)
    .slice(1)
    .map((site, index) => {
      const name = `website-${index + 2}`
      return (
        <FieldsProvider
          key={name}
          value={{ entry: { type: 'login', title: '', [name]: site.url }, set: null, attempted: false }}
        >
          <UrlField name={name} />
        </FieldsProvider>
      )
    })
}
