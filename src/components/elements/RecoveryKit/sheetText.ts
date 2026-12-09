import type { TFunction } from 'i18next'

/**
 * The kit as a text file: what the sheet shows and what it says, in the
 * user's language, for a printer or a drawer rather than for this device.
 */
export const sheetText = (t: TFunction, code: string, date: string): string =>
  [
    t('{{appName}} recovery kit'),
    date,
    '',
    code,
    '',
    ...explanation(t),
    ''
  ].join('\n')

/** The two or three plain sentences the kit carries wherever it is shown. */
export const explanation = (t: TFunction): string[] => [
  t('This code opens your vault if you forget your master password.'),
  t('Keep it off your devices: on paper, or somewhere only you can reach.'),
  t('Anyone with this code and a copy of your vault can open it.')
]
