import { useFavicon } from '@/hooks/useFavicon'
import { AtGlyph, GlobeGlyph, PhoneFieldGlyph } from '../../../../Main/icons'
import { hostOf } from '../../formats'
import type { FieldType } from '../types'

/**
 * The mark in front of a typed value, as the fixed rows wear theirs: a URL's
 * favicon (the globe until there is one), an address's @ and a phone's
 * handset. Text, a secret, several lines and a date have none.
 */
export default function Sigil({ type, value }: { type: FieldType; value: string }) {
  const icon = useFavicon(type === 'url' ? hostOf(value) || undefined : undefined)

  if (type === 'url')
    return icon ? (
      <img src={icon} alt="" className="h-4 w-4 rounded-sm object-cover" />
    ) : (
      <GlobeGlyph size={14} />
    )
  if (type === 'email') return <AtGlyph size={14} />
  if (type === 'phone') return <PhoneFieldGlyph size={14} />
  return null
}
