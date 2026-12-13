import type { TFunction } from 'i18next'
import type { WebDavLogin } from '@/api/provider'

/** What is wrong with each field, in the words shown under it. */
export interface Problems {
  url?: string
  user?: string
  password?: string
}

// A server on this device: the one place plain HTTP is let through, since the
// password never leaves the machine.
const isLoopback = (hostname: string): boolean =>
  hostname === 'localhost' || hostname === '[::1]' || /^127(\.\d{1,3}){3}$/.test(hostname)

const parse = (address: string): URL | null => {
  try {
    return new URL(address)
  } catch {
    return null
  }
}

/**
 * The checks that need no server, made before anything is sent. Rust makes
 * them again, and the rest (the sign-in, the folder, writing there) only it
 * can make.
 */
export const check = (t: TFunction, login: WebDavLogin): Problems => {
  const problems: Problems = {}
  const address = login.url.trim()
  if (!address) problems.url = t('Enter the address of the folder')
  else {
    const url = parse(address)
    if (!url || (url.protocol !== 'https:' && url.protocol !== 'http:') || !url.hostname)
      problems.url = t('Enter a web address that starts with https://')
    else if (url.protocol === 'http:' && !isLoopback(url.hostname))
      problems.url = t('Use https://. Plain http:// only reaches a server on this device.')
    else if (url.username || url.password)
      problems.url = t('Put the user name and password in their own fields')
  }
  if (!login.user) problems.user = t('Enter your user name')
  else if (login.user.includes(':')) problems.user = t('A user name cannot contain a colon')
  if (!login.password) problems.password = t('Enter the password')
  return problems
}

export const hasProblems = (problems: Problems): boolean =>
  Object.values(problems).some(Boolean)
