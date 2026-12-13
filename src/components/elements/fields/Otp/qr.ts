import type { TKey } from '@/i18n'
import type { OtpQr } from '@/api/tools'
import type { EntryDraft } from '@/kinds/draft'
import { filled } from '../formats'
import { otpStored } from './secret'

type Found = Extract<OtpQr, { status: 'found' }>

/**
 * Why a picture filled nothing in, as the row says it. A link the generator
 * refuses — counter-based, or asking for what it cannot generate — is refused
 * in the words a pasted one is.
 */
export const QR_PROBLEM: Record<Exclude<OtpQr['status'], 'found'>, TKey> = {
  none: 'No QR code in that picture',
  notOtp: 'That QR code is not a one-time code link',
  refused: 'Not a one-time-password secret'
}

/** A picture that could not be opened at all, or a read that failed. */
export const QR_UNREADABLE: TKey = 'That image could not be read.'

/**
 * What a found link writes into the draft: the code as a pasted link is kept
 * (`otpStored`), and the title and username from who it is for, where the
 * user has not given them yet.
 */
export const qrFill = (found: Found, draft: EntryDraft, name = 'otp'): Record<string, string> => {
  const fill: Record<string, string> = { [name]: otpStored(found.link) || found.link }
  if (found.issuer && !filled(draft.title)) fill.title = found.issuer
  if (found.account && !filled(draft.username)) fill.username = found.account
  return fill
}
