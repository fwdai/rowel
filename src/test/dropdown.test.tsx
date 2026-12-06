import { useState } from 'react'
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Dropdown, DropdownItem } from '@/components/elements/Dropdown'

const Harness = ({
  onPick = vi.fn(),
  closing = false
}: {
  onPick?: (label: string) => void
  /** Picking closes the menu, as a menu that chooses one of several does. */
  closing?: boolean
}) => {
  const [open, setOpen] = useState(false)
  const pick = (label: string) => {
    onPick(label)
    if (closing) setOpen(false)
  }
  return (
    <div className="relative">
      <button type="button" data-testid="trigger" onClick={() => setOpen(true)}>
        Open
      </button>
      {open && (
        <Dropdown onBlur={() => setOpen(false)}>
          <DropdownItem testid="item-one" onClick={() => pick('one')}>
            One
          </DropdownItem>
          <DropdownItem testid="item-two" onClick={() => pick('two')}>
            Two
          </DropdownItem>
          <DropdownItem testid="item-three" onClick={() => pick('three')}>
            Three
          </DropdownItem>
        </Dropdown>
      )}
    </div>
  )
}

const open = async () => {
  render(<Harness />)
  await userEvent.click(screen.getByTestId('trigger'))
}

describe('Dropdown', () => {
  it('exposes menu semantics and focuses the first item on open', async () => {
    await open()

    expect(screen.getByRole('menu')).toBeInTheDocument()
    expect(screen.getAllByRole('menuitem')).toHaveLength(3)
    expect(screen.getByTestId('item-one')).toHaveFocus()
  })

  it('moves focus with the arrow keys, wrapping around the ends', async () => {
    await open()

    await userEvent.keyboard('{ArrowDown}')
    expect(screen.getByTestId('item-two')).toHaveFocus()

    // Past the last item, focus wraps to the first.
    await userEvent.keyboard('{ArrowDown}{ArrowDown}')
    expect(screen.getByTestId('item-one')).toHaveFocus()

    // And back off the first end to the last.
    await userEvent.keyboard('{ArrowUp}')
    expect(screen.getByTestId('item-three')).toHaveFocus()
  })

  it('closes on Escape and hands focus back to the trigger', async () => {
    await open()

    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(screen.getByTestId('trigger')).toHaveFocus()
  })

  // The picked item goes with the menu; the keyboard is not left nowhere.
  it('hands focus back to the trigger when a pick closes it', async () => {
    render(<Harness closing />)
    await userEvent.click(screen.getByTestId('trigger'))
    await userEvent.keyboard('{ArrowDown}{Enter}')

    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(screen.getByTestId('trigger')).toHaveFocus()
  })

  it('keeps Escape from reaching the overlay listeners underneath', async () => {
    // Modal and Generator bind Escape on `window`, Sheet on `document`. A menu
    // can be open beneath any of them (⌘G and ⌘N do not close it), and one
    // press must dismiss only the menu.
    const outer = vi.fn()
    window.addEventListener('keydown', outer)
    try {
      await open()
      await userEvent.keyboard('{Escape}')

      expect(screen.queryByRole('menu')).not.toBeInTheDocument()
      expect(outer).not.toHaveBeenCalled()
    } finally {
      window.removeEventListener('keydown', outer)
    }
  })

  it('activates the focused item with Enter and with Space', async () => {
    const onPick = vi.fn()
    render(<Harness onPick={onPick} />)
    await userEvent.click(screen.getByTestId('trigger'))

    await userEvent.keyboard('{Enter}')
    expect(onPick).toHaveBeenLastCalledWith('one')

    await userEvent.keyboard('{ArrowDown} ')
    expect(onPick).toHaveBeenLastCalledWith('two')
  })

  it('closes when the scrim is clicked', async () => {
    await open()

    await userEvent.click(screen.getByTestId('dropdown-scrim'))
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })
})
