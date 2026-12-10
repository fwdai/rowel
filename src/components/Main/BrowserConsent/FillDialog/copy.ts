import type { TFunction } from 'i18next'
import type { FillAsk } from '@/api/browser'

/** What the dialog says for a card ask or an address ask, naming the page by its origin. */
export const fillCopy = (t: TFunction, ask: FillAsk) =>
  ask.kind === 'card'
    ? {
        title: t('Fill a card on {{site}}?', { site: ask.origin }),
        hint: t('Pick the card to fill. The page gets only what its form asks for.'),
        empty: t('There are no cards in this lockbox.'),
        untitled: t('Untitled credit card')
      }
    : {
        title: t('Fill an address on {{site}}?', { site: ask.origin }),
        hint: t('Pick the address to fill. The page gets only what its form asks for.'),
        empty: t(
          'There are no addresses in this lockbox. An address is a custom item made from the Address template.'
        ),
        untitled: t('Untitled item')
      }
