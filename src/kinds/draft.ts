import type { EntryType, ExtraField, Passkey, PasswordHistoryItem, Website } from '@/api/types'

/**
 * Everything a draft key can hold. Text is what the fields type; the list
 * shapes are the blocks that edit a whole collection at once — tags, the
 * passkeys a login carries, the free-form extra fields and a login's websites
 * — plus the password history a revealed login carries and nothing edits.
 */
export type DraftValue =
  | string
  | string[]
  | Passkey[]
  | ExtraField[]
  | PasswordHistoryItem[]
  | Website[]

// Editable draft used by the entry form; ids/timestamps are added on save.
// The empty draft each kind starts from lives with that kind (src/kinds).
export interface EntryDraft {
  id?: string
  type: EntryType
  title: string
  tags?: string[]
  extra?: ExtraField[]
  createdAt?: string
  updatedAt?: string
  password_updated_at?: string
  // Read-only here: the core keeps it and ignores what a save sends back.
  passwordHistory?: PasswordHistoryItem[]
  // Passkeys are in the union so a draft spread from a revealed login carries
  // them through the editor untouched; no form field edits them.
  [field: string]: DraftValue | undefined
}
