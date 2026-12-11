/**
 * What a key pressed in the quick window's field asks for. The field keeps
 * focus throughout, so every key is read here first and only the ones that
 * mean nothing below are left to the field (typing, moving the caret).
 *
 * - `move`: ↑/↓ walk the rows (the items, or an item's actions).
 * - `run`: ⏎ — an item's primary copy, or the focused action.
 * - `open`: → (with the caret at the end of what is typed) or Tab — the
 *   focused item's actions.
 * - `back`: ←, ⇧Tab or Esc out of the actions, to the items.
 * - `hold`: a key that would take focus out of the field (Tab with nothing to
 *   open, ⇧Tab over the items) and so does nothing.
 *
 * Esc over the items is not read here: it puts the window away from anywhere
 * in it (`useQuickWindow`).
 */
export type Intent =
  | { type: 'move'; step: 1 | -1 }
  | { type: 'run' }
  | { type: 'open' }
  | { type: 'back' }
  | { type: 'hold' }

interface Where {
  /** An item's actions are on screen rather than the items. */
  actions: boolean
  /** The caret sits after the last character typed, so → has nowhere to go. */
  caretAtEnd: boolean
  shift: boolean
}

export const intentOf = (key: string, { actions, caretAtEnd, shift }: Where): Intent | null => {
  switch (key) {
    case 'ArrowDown':
      return { type: 'move', step: 1 }
    case 'ArrowUp':
      return { type: 'move', step: -1 }
    case 'Enter':
      return { type: 'run' }
    case 'Tab':
      if (shift) return actions ? { type: 'back' } : { type: 'hold' }
      return actions ? { type: 'hold' } : { type: 'open' }
    case 'ArrowRight':
      return !actions && caretAtEnd ? { type: 'open' } : null
    case 'ArrowLeft':
      return actions ? { type: 'back' } : null
    case 'Escape':
      return actions ? { type: 'back' } : null
    default:
      return null
  }
}

/** One step along `count` rows from `at`, wrapping round at either end. */
export const step = (at: number, by: 1 | -1, count: number): number =>
  count === 0 ? 0 : (at + by + count) % count
