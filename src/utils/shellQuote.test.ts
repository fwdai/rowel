import { describe, it, expect } from 'vitest'
import { shellQuote } from './shellQuote'

describe('shellQuote', () => {
  it('leaves a word a shell reads nothing into as it is', () => {
    expect(shellQuote('/home/me/code/api/.env.production', false)).toBe('/home/me/code/api/.env.production')
    expect(shellQuote('C:\\Users\\me\\code\\.env', true)).toBe('C:\\Users\\me\\code\\.env')
  })

  it('puts anything else in single quotes, where nothing runs or expands', () => {
    expect(shellQuote('/home/me/my code/.env', false)).toBe("'/home/me/my code/.env'")
    expect(shellQuote('/home/me/$(id)/.env', false)).toBe("'/home/me/$(id)/.env'")
    expect(shellQuote('/home/me/`id`/.env', false)).toBe("'/home/me/`id`/.env'")
    expect(shellQuote('/home/me/a;b/.env', false)).toBe("'/home/me/a;b/.env'")
    expect(shellQuote('/home/me/a\\b/.env', false)).toBe("'/home/me/a\\b/.env'")
    expect(shellQuote('C:\\Users\\me\\$(calc)\\.env', true)).toBe("'C:\\Users\\me\\$(calc)\\.env'")
    expect(shellQuote('', false)).toBe("''")
  })

  it('keeps a single quote inside from ending the quotes', () => {
    expect(shellQuote("/home/me/it's/.env", false)).toBe("'/home/me/it'\\''s/.env'")
    expect(shellQuote("C:\\Users\\me\\it's\\.env", true)).toBe("'C:\\Users\\me\\it''s\\.env'")
  })
})
