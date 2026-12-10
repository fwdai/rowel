import type { TKey } from '@/i18n'
import type { ImportFormat } from '@/api/imports'
import type { Brand } from '@/components/elements/BrandMark'

// One entry per app an export can come from. The featured ones get a tile of
// their own, in this order, three to a row; the rest sit behind the sixth
// tile's menu (see `OtherTile`), so the pane leads with the apps most people
// are leaving. A backup of our own is not one of them: it has its own row
// (BackupCard), with its own picker and password.
export interface ImportApp {
  key: string
  // Initials, worn where the app has no mark of its own (see `brand`).
  badge: string
  // The app's own mark, in place of the initials.
  brand?: Brand
  name: TKey
  hint: TKey
  // The hint on a device this app can hand its data to directly, where the
  // tile explains that instead of picking an export file (see `Tiles`).
  exchangeHint?: TKey
  format: ImportFormat
  featured?: boolean
}

export const APPS: ImportApp[] = [
  {
    key: 'apple',
    brand: 'apple',
    badge: 'AP',
    name: 'Apple Passwords',
    hint: 'iCloud Keychain, .csv export',
    exchangeHint: 'Export from the Passwords app',
    format: 'apple',
    featured: true
  },
  {
    key: '1password',
    brand: '1password',
    badge: '1P',
    name: '1Password',
    hint: '.1pux or .csv export',
    format: '1password',
    featured: true
  },
  {
    key: 'lastpass',
    brand: 'lastpass',
    badge: 'LP',
    name: 'LastPass',
    hint: '.csv export',
    format: 'lastpass',
    featured: true
  },
  {
    key: 'bitwarden',
    brand: 'bitwarden',
    badge: 'BW',
    name: 'Bitwarden',
    hint: '.json export',
    format: 'bitwarden',
    featured: true
  },
  {
    key: 'keepass',
    brand: 'keepass',
    badge: 'KP',
    name: 'KeePass',
    hint: '.csv export',
    format: 'keepass',
    featured: true
  },
  { key: 'chrome', badge: 'CH', name: 'Chrome / Safari', hint: '.csv export', format: 'chrome' },
  { key: 'enpass', badge: 'EP', name: 'Enpass', hint: '.json export', format: 'enpass' },
  {
    key: 'cxf',
    badge: 'CXF',
    name: 'FIDO Credential Exchange (CXF)',
    hint: '.json export',
    format: 'cxf'
  },
  { key: 'csv', badge: 'CSV', name: 'Generic CSV', hint: '.csv export', format: 'csv' }
]

export const FEATURED = APPS.filter(app => app.featured)
export const OTHERS = APPS.filter(app => !app.featured)

// The authenticator apps. What they hold is one-time codes, each of which goes
// onto the login it belongs to when the lockbox has one (`ImportReport.attached`),
// so they sit in a row of their own under the password managers. Google
// Authenticator's export is QR codes on its screen, so its tile picks pictures.
export const AUTHENTICATORS: ImportApp[] = [
  {
    key: 'google',
    badge: 'GA',
    name: 'Google Authenticator',
    hint: 'Screenshots of its transfer QR codes',
    format: 'google'
  },
  { key: 'aegis', badge: 'AE', name: 'Aegis', hint: '.json export, unencrypted', format: 'aegis' },
  { key: '2fas', badge: '2FA', name: '2FAS', hint: '.2fas backup, no password', format: '2fas' }
]
