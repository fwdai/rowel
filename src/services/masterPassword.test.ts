import { describe, it, expect, vi } from 'vitest'
import { t } from '@/i18n'
import { masterPasswordError } from '@/services/masterPassword'

/*
 * The one rule a master password is set under, at the first run and at a
 * change: at least 12 characters, and a zxcvbn score of 2 or more. The engine
 * stands in with the score a spec gives it, so length and score are tested
 * apart.
 */

const engine = vi.hoisted(() => ({ score: 4 }))

vi.mock('@/services/strengthEngine', () => ({
  zxcvbn: { check: () => ({ score: engine.score, feedback: { warning: null, suggestions: [] } }) }
}))

describe('masterPasswordError', () => {
  it('asks for a password when there is none', async () => {
    expect(await masterPasswordError('', t)).toBe('Fill in the password')
  })

  it('refuses one shorter than 12 characters, however it scores', async () => {
    engine.score = 4
    expect(await masterPasswordError('eleven-char', t)).toBe('Use at least 12 characters')
  })

  it('refuses a long one that is easy to guess', async () => {
    engine.score = 1
    expect(await masterPasswordError('aaaaaaaaaaaaaa', t)).toBe('Choose a stronger master password')
  })

  it('takes a long one that scores well enough', async () => {
    engine.score = 2
    expect(await masterPasswordError('twelve-chars', t)).toBeNull()
  })
})
