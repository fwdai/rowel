import { describe, it, expect, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import IconsGroup from '@/components/Main/Sidebar/Settings/Sections/Security/IconsGroup'
import { resetFavicons, useFavicon } from '@/hooks/useFavicon'
import { hydratePrefs, useUi, DEFAULT_PREFS } from '@/store'
import { calls, mockCommand } from './ipc'

const ICON = 'data:image/png;base64,AAAA'

// What a list row does with its host: the icon, or nothing until there is one.
const Row = () => {
  const icon = useFavicon('example.com')
  return icon ? <img src={icon} alt="" data-testid="icon" /> : null
}

beforeEach(resetFavicons)

// "Download icons": on by default. Rust is what stops the requests, so all the
// switch does here is save the choice — and, turned back on, send whatever is
// on screen to ask again.
describe('download icons', () => {
  it('is a switch, on by default, that is saved when flipped', async () => {
    render(<IconsGroup />)
    const toggle = screen.getByTestId('settings-fetch-icons-toggle')
    expect(toggle).toHaveAttribute('aria-checked', 'true')

    await userEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-checked', 'false')
    expect(calls('set_settings')).toContainEqual({ patch: { fetchIcons: false } })
  })

  it('asks again for the icons on screen once it is switched back on', async () => {
    hydratePrefs({ ...DEFAULT_PREFS, fetchIcons: false })
    // Off, the backend answers from its cache alone: nothing for this host.
    mockCommand('fetch_favicon', () => null)
    render(
      <>
        <IconsGroup />
        <Row />
      </>
    )
    await waitFor(() => expect(calls('fetch_favicon')).toHaveLength(1))
    expect(screen.queryByTestId('icon')).not.toBeInTheDocument()

    mockCommand('fetch_favicon', () => ICON)
    await userEvent.click(screen.getByTestId('settings-fetch-icons-toggle'))

    expect(await screen.findByTestId('icon')).toHaveAttribute('src', ICON)
    expect(calls('fetch_favicon')).toHaveLength(2)
  })

  it('leaves the icons on screen alone when it is switched off', async () => {
    mockCommand('fetch_favicon', () => ICON)
    render(
      <>
        <IconsGroup />
        <Row />
      </>
    )
    await screen.findByTestId('icon')

    await userEvent.click(screen.getByTestId('settings-fetch-icons-toggle'))
    await waitFor(() =>
      expect(calls('set_settings')).toContainEqual({ patch: { fetchIcons: false } })
    )

    expect(screen.getByTestId('icon')).toBeInTheDocument()
    expect(calls('fetch_favicon')).toHaveLength(1)
  })

  // Rust enforces the setting and keeps the old value when the write fails,
  // so a switch left reading off would be saying downloads had stopped.
  it('goes back, and says so, when switching it off could not be saved', async () => {
    mockCommand('set_settings', () => Promise.reject({ kind: 'io', message: 'disk full' }))
    render(<IconsGroup />)
    const toggle = screen.getByTestId('settings-fetch-icons-toggle')

    await userEvent.click(toggle)

    await waitFor(() => expect(toggle).toHaveAttribute('aria-checked', 'true'))
    expect(useUi.getState().notice).toBe('Could not save. Please try again.')
  })

  // The switch is the choice, which is the user's at once; the saves behind
  // it are Rust's to answer, one at a time.
  describe('flipped again while a save is out', () => {
    // Every save waits here until the test answers it.
    const saves: { keep: () => void; fail: () => void }[] = []
    const holdSaves = () => {
      saves.length = 0
      mockCommand(
        'set_settings',
        ({ patch }) =>
          new Promise((resolve, reject) => {
            saves.push({
              keep: () => resolve({ ...DEFAULT_PREFS, ...(patch as object) }),
              fail: () => reject({ kind: 'io', message: 'disk full' })
            })
          })
      )
    }
    const settled = () => new Promise(resolve => setTimeout(resolve, 0))

    it('moves at every flip and saves the choice it was left on', async () => {
      holdSaves()
      render(<IconsGroup />)
      const toggle = screen.getByTestId('settings-fetch-icons-toggle')

      await userEvent.click(toggle)
      expect(toggle).toHaveAttribute('aria-checked', 'false')
      await userEvent.click(toggle)
      expect(toggle).toHaveAttribute('aria-checked', 'true')
      expect(calls('set_settings')).toEqual([{ patch: { fetchIcons: false } }])

      saves[0].keep()
      await waitFor(() => expect(saves).toHaveLength(2))
      expect(toggle).toHaveAttribute('aria-checked', 'true')
      saves[1].keep()
      await settled()

      expect(toggle).toHaveAttribute('aria-checked', 'true')
      expect(calls('set_settings')).toEqual([
        { patch: { fetchIcons: false } },
        { patch: { fetchIcons: true } }
      ])
    })

    it('saves nothing more when it is flipped back to what the save out is for', async () => {
      holdSaves()
      render(<IconsGroup />)
      const toggle = screen.getByTestId('settings-fetch-icons-toggle')

      await userEvent.click(toggle)
      await userEvent.click(toggle)
      await userEvent.click(toggle)
      expect(toggle).toHaveAttribute('aria-checked', 'false')

      saves[0].keep()
      await settled()

      expect(toggle).toHaveAttribute('aria-checked', 'false')
      expect(calls('set_settings')).toHaveLength(1)
    })

    // Rust never left "on", so that is what the switch has to end on.
    it('ends on what Rust holds when the save out fails', async () => {
      holdSaves()
      render(<IconsGroup />)
      const toggle = screen.getByTestId('settings-fetch-icons-toggle')

      await userEvent.click(toggle)
      await userEvent.click(toggle)
      await userEvent.click(toggle)
      expect(toggle).toHaveAttribute('aria-checked', 'false')

      saves[0].fail()
      await waitFor(() => expect(useUi.getState().notice).not.toBeNull())
      await settled()

      expect(toggle).toHaveAttribute('aria-checked', 'true')
      expect(calls('set_settings')).toHaveLength(1)
    })
  })
})
