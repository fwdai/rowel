import type { TFunction } from 'i18next'
import type { GrantMode } from '@/api/browser'

/**
 * A row's mode in words, for the modes a fill row does not need spelling
 * out: a header rule or grant is a secret sent in a request's header, a token
 * one a short-lived token minted from it sent there instead, a body one a
 * secret sent as data in a request's body, an env one a secret in a
 * command's environment, a sign one an SSH key's signature. A fill (and a
 * passkey) says nothing — it is what the list has always shown.
 */
export const modeWords = (t: TFunction, mode: GrantMode): string | null => {
  switch (mode) {
    case 'header':
      return t('as a request header')
    case 'token':
      return t('as a short-lived token in a request header')
    case 'body':
      return t('as data in a request body')
    case 'env':
      return t("in a command's environment")
    case 'sign':
      return t('as an SSH signature')
    default:
      return null
  }
}
