import { cx } from '@/utils/cx'
import { VALUE_LINE } from '../../../tokens'

// The value column at the fixed rows' tiers in both modes (see Field): 13px
// on the desktop, 16px on the phone, and a mask spaced like a secret's there.
export const ink = (masked: boolean) =>
  cx(VALUE_LINE, 'w-full text-base max-md:text-lg', masked && 'max-md:tracking-secret')

// The same tiers for a value of several lines, which wraps and grows rather
// than holding to one.
export const blockInk = (masked: boolean) =>
  cx(
    'block min-h-6 w-full whitespace-pre-wrap break-words leading-6 text-base max-md:text-lg',
    masked && 'max-md:tracking-secret'
  )

export const BOX =
  'border-b border-line2 bg-transparent outline-none transition-colors focus:border-accent-line'
