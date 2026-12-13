import type { ComponentType } from 'react'
import type { TKey } from '@/i18n'
import { MatchExactGlyph, MatchNeverGlyph, MatchSiteGlyph } from '../../../Main/icons'
import { DEFAULT_RULE, type Rule } from './websites'

interface RuleCopy {
  rule: Rule
  /** The rule's name, in the menu and on its trigger. */
  label: TKey
  /** One line under the name in the menu: which pages it fills. */
  hint: TKey
  /** Reading, the quiet note after a website not under the default rule. */
  note?: TKey
  Glyph: ComponentType<{ size?: number }>
}

// How each rule is drawn and said, in the order the menu offers them: widest
// first. Which pages each one actually fills is the core's to decide
// (`host::website_matches`); this is only what the editor calls them.
export const RULES: readonly RuleCopy[] = [
  {
    rule: 'site',
    label: 'Whole site',
    hint: 'This site and its subdomains',
    Glyph: MatchSiteGlyph
  },
  {
    rule: 'exact',
    label: 'Exact host',
    hint: 'Only this exact host',
    note: 'Exact host only',
    Glyph: MatchExactGlyph
  },
  {
    rule: 'never',
    label: 'Never',
    hint: 'Never fill here',
    note: 'Never filled',
    Glyph: MatchNeverGlyph
  }
]

/**
 * The copy for a website's rule, or `undefined` for one a newer build wrote:
 * that one is kept as it came until a rule is picked, and no menu item is
 * checked for it.
 */
export const ruleOf = (match: string): RuleCopy | undefined => RULES.find(r => r.rule === match)

export const isDefaultRule = (match: string): boolean => match === DEFAULT_RULE
