/**
 * `items` run together the way `locale` writes a list — "a, b and c", "a, b
 * und c", "a、b和c" — with each item kept as it is (a link, say) and the words
 * between them as strings. The language's own conjunction and commas, from
 * `Intl.ListFormat`, rather than a translated ", " and " and ".
 */
export const joinList = <T>(items: readonly T[], locale: string): (T | string)[] =>
  new Intl.ListFormat(locale, { type: 'conjunction' })
    .formatToParts(items.map((_, index) => String(index)))
    .map(part => (part.type === 'element' ? items[Number(part.value)] : part.value))
