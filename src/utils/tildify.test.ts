import { describe, it, expect } from 'vitest'
import { tildify } from './tildify'

describe('tildify', () => {
  it('writes the home folder at the start of a path as ~', () => {
    expect(tildify('/home/me/code/.env', '/home/me')).toBe('~/code/.env')
    expect(tildify('/home/me', '/home/me')).toBe('~')
    expect(tildify('C:\\Users\\me\\code', 'C:\\Users\\me')).toBe('~\\code')
  })

  it('leaves a path outside it, or a home it does not know, as it is', () => {
    expect(tildify('/home/meg/code', '/home/me')).toBe('/home/meg/code')
    expect(tildify('/srv/site', '/home/me')).toBe('/srv/site')
    expect(tildify('/home/me/code', undefined)).toBe('/home/me/code')
  })
})
