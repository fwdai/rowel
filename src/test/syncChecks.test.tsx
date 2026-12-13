import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { useApp } from '@/store'
import { CHECK_INTERVAL_MS, CHECK_THROTTLE_MS, useSyncChecks } from '@/hooks/useSyncChecks'
import { calls } from './ipc'

const connect = (configured: boolean) =>
  act(() => {
    useApp.setState(state => ({ sync: { ...state.sync, configured } }))
  })

const focus = () => act(() => void window.dispatchEvent(new Event('focus')))

const show = (state: DocumentVisibilityState) =>
  act(() => {
    Object.defineProperty(document, 'visibilityState', { value: state, configurable: true })
    document.dispatchEvent(new Event('visibilitychange'))
  })

describe('sync checks while unlocked', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    connect(true)
  })

  afterEach(() => {
    vi.useRealTimers()
    show('visible')
  })

  // The unlock has just run a sync: coming back to the window straight away
  // asks for nothing more.
  it('waits out the throttle from the unlock before the first look', () => {
    renderHook(() => useSyncChecks())
    focus()
    expect(calls('sync_check')).toHaveLength(0)

    act(() => void vi.advanceTimersByTime(CHECK_THROTTLE_MS))
    focus()
    expect(calls('sync_check')).toHaveLength(1)
  })

  it('looks on focus and on a return to the foreground, at most once a minute', () => {
    renderHook(() => useSyncChecks())
    act(() => void vi.advanceTimersByTime(CHECK_THROTTLE_MS))

    focus()
    show('visible')
    focus()
    expect(calls('sync_check')).toHaveLength(1)

    act(() => void vi.advanceTimersByTime(CHECK_THROTTLE_MS))
    show('hidden')
    expect(calls('sync_check')).toHaveLength(1)
    show('visible')
    expect(calls('sync_check')).toHaveLength(2)
  })

  it('looks every fifteen minutes on its own', () => {
    renderHook(() => useSyncChecks())
    act(() => void vi.advanceTimersByTime(CHECK_INTERVAL_MS))
    expect(calls('sync_check')).toHaveLength(1)
    act(() => void vi.advanceTimersByTime(CHECK_INTERVAL_MS))
    expect(calls('sync_check')).toHaveLength(2)
  })

  // Unmounted with the unlocked vault, which is what a lock does to it.
  it('stops on lock', () => {
    const { unmount } = renderHook(() => useSyncChecks())
    unmount()
    act(() => void vi.advanceTimersByTime(CHECK_INTERVAL_MS * 2))
    focus()
    expect(calls('sync_check')).toHaveLength(0)
  })

  it('asks nothing of a vault that does not sync', () => {
    connect(false)
    renderHook(() => useSyncChecks())
    act(() => void vi.advanceTimersByTime(CHECK_INTERVAL_MS))
    focus()
    expect(calls('sync_check')).toHaveLength(0)
  })
})
