import type { TFunction } from 'i18next'
import { evaluate, MIN_LENGTH } from './strength'

/**
 * Why a chosen master password cannot be used, as the message to show — `null`
 * when it can. Asked wherever one is set rather than typed (the first run, a
 * change in Settings), so the bar is the same in both. Rust holds the length
 * too, where it sets one (`commands::auth::require_new_password`); the score
 * is this side's alone. Async because the dictionaries are fetched on first
 * use.
 */
export const masterPasswordError = async (
  password: string,
  t: TFunction
): Promise<string | null> => {
  if (!password) return t('Fill in the password')
  const { tooShort, acceptable } = await evaluate(password)
  if (tooShort) return t('Use at least {{count}} characters', { count: MIN_LENGTH })
  if (!acceptable) return t('Choose a stronger master password')
  return null
}
