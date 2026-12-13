import { CustomGlyph } from '@/components/Main/icons'
import { templateOf } from './templates'

interface Props {
  /** As the row's metadata carries it: free text from the vault. */
  template?: string
  size: number
}

/**
 * The mark a custom item wears on a tile — a bank for a bank account, a fan of
 * waves for a Wi-Fi network — and the kind's own for one made from no
 * template, or from one this build does not know.
 */
export default function TemplateGlyph({ template, size }: Props) {
  const Glyph = templateOf(template)?.Glyph ?? CustomGlyph
  return <Glyph size={size} />
}
