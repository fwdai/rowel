import { describe, it, expect } from 'vitest'
import { intentOf, step } from './keys'

const items = { actions: false, caretAtEnd: true, shift: false }
const actions = { actions: true, caretAtEnd: true, shift: false }

describe('intentOf', () => {
  it('walks the rows with the arrows and runs the focused one on ⏎', () => {
    expect(intentOf('ArrowDown', items)).toEqual({ type: 'move', step: 1 })
    expect(intentOf('ArrowUp', actions)).toEqual({ type: 'move', step: -1 })
    expect(intentOf('Enter', items)).toEqual({ type: 'run' })
    expect(intentOf('Enter', actions)).toEqual({ type: 'run' })
  })

  it('opens the actions on → at the end of the query, or on Tab', () => {
    expect(intentOf('ArrowRight', items)).toEqual({ type: 'open' })
    expect(intentOf('Tab', items)).toEqual({ type: 'open' })
  })

  // Mid-query, → is the caret's.
  it('leaves → to the field while the caret has somewhere to go', () => {
    expect(intentOf('ArrowRight', { ...items, caretAtEnd: false })).toBeNull()
    expect(intentOf('ArrowLeft', items)).toBeNull()
  })

  it('goes back to the items on ←, ⇧Tab or Esc', () => {
    expect(intentOf('ArrowLeft', actions)).toEqual({ type: 'back' })
    expect(intentOf('Tab', { ...actions, shift: true })).toEqual({ type: 'back' })
    expect(intentOf('Escape', actions)).toEqual({ type: 'back' })
  })

  // Esc over the items puts the window away, which is the window's to do.
  it('leaves Esc over the items to the window', () => {
    expect(intentOf('Escape', items)).toBeNull()
  })

  // Nothing else is focusable, so Tab never takes focus out of the field.
  it('holds Tab where it has nowhere to go', () => {
    expect(intentOf('Tab', actions)).toEqual({ type: 'hold' })
    expect(intentOf('Tab', { ...items, shift: true })).toEqual({ type: 'hold' })
  })

  it('leaves typing to the field', () => {
    expect(intentOf('a', items)).toBeNull()
    expect(intentOf('Backspace', actions)).toBeNull()
  })
})

describe('step', () => {
  it('wraps round at either end', () => {
    expect(step(2, 1, 3)).toBe(0)
    expect(step(0, -1, 3)).toBe(2)
    expect(step(0, 1, 0)).toBe(0)
  })
})
