import { describe, it, expect } from 'vitest'
import type { ExtraField } from '@/api/types'
import { wifiCode } from './wifi'

const network = (ssid: string, password: string, security = 'WPA2'): ExtraField[] => [
  { key: 'ssid', label: 'Network name', value: ssid },
  { key: 'password', label: 'Password', value: password, secret: true },
  { key: 'security', label: 'Security', value: security }
]

describe('wifiCode', () => {
  it('writes the join code phones read', () => {
    expect(wifiCode(network('Home', 'hunter22'))).toBe('WIFI:T:WPA;S:Home;P:hunter22;;')
  })

  // The format's reserved characters, each behind a backslash, in both values.
  it('escapes ; , : \\ and " in the name and the password', () => {
    expect(wifiCode(network('My;Net,work', 'a:b\\c"d'))).toBe(
      'WIFI:T:WPA;S:My\\;Net\\,work;P:a\\:b\\\\c\\"d;;'
    )
  })

  it('names the security in the format’s own words', () => {
    expect(wifiCode(network('Cafe', 'secret', 'WEP-128'))).toBe('WIFI:T:WEP;S:Cafe;P:secret;;')
    expect(wifiCode(network('Office', 'secret', 'WPA3 Personal'))).toBe(
      'WIFI:T:WPA;S:Office;P:secret;;'
    )
    expect(wifiCode(network('Open', ''))).toBe('WIFI:T:nopass;S:Open;P:;;')
  })

  // Found by key: the user may have called the rows anything.
  it('reads the fields by their keys, and draws nothing without a network', () => {
    const renamed = network('Home', 'pw').map(field => ({ ...field, label: 'x' }))
    expect(wifiCode(renamed)).toBe('WIFI:T:WPA;S:Home;P:pw;;')
    expect(wifiCode(network(' ', 'pw'))).toBeNull()
    expect(wifiCode([])).toBeNull()
  })
})
