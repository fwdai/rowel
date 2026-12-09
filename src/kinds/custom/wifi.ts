import type { ExtraField } from '@/api/types'

// The format's reserved characters, each escaped with a backslash.
const escape = (value: string) => value.replace(/[\\;,":]/g, char => `\\${char}`)

const valueOf = (fields: ExtraField[], key: string) =>
  fields.find(field => field.key === key)?.value ?? ''

/**
 * The text of the code a phone's camera joins a Wi-Fi network from:
 * `WIFI:T:<security>;S:<ssid>;P:<password>;;`, the format phones read. The
 * security is the format's word for what the item says: WEP when it says
 * so, none for a network without a password, and WPA for the rest, which is
 * how the format names every WPA generation. `null` while the item names no
 * network. The fields are found by their template keys, whatever the user
 * calls them.
 */
export const wifiCode = (fields: ExtraField[]): string | null => {
  const ssid = valueOf(fields, 'ssid')
  if (!ssid.trim()) return null
  const password = valueOf(fields, 'password')
  const security = !password ? 'nopass' : /wep/i.test(valueOf(fields, 'security')) ? 'WEP' : 'WPA'
  return `WIFI:T:${security};S:${escape(ssid)};P:${escape(password)};;`
}
