import type { CSSProperties, ReactNode, Ref } from 'react'
import { useTranslation } from 'react-i18next'
import { useBack } from '@/hooks/useBack'
import { cx } from '@/utils/cx'
import Back from '@/assets/images/back.svg?react'
import Aurora from './Aurora'
import NoticeToast from './NoticeToast'
import VaultFooter from './VaultFooter'
import { LABEL } from './tokens'

interface Props {
  children: ReactNode
  onBack?: () => void
  /**
   * Draw the footer strip (where the vault lives + the version; see
   * VaultFooter). The lock screen's: it says which vault is about to open. The
   * first run has no vault yet, so it draws none — and nothing else sits under
   * its content.
   */
  footer?: boolean
  /**
   * The content lays itself out over the shell's whole height — the phone
   * lock screen's three bands — rather than centring as one block, which is
   * what a form or a card wants.
   */
  fill?: boolean
  /**
   * The ground's own inline style: a caller sized to the visual viewport
   * (`viewportStyle`) passes its height here, so the keyboard shortens the
   * ground rather than covering what is centred on it.
   */
  style?: CSSProperties
  /**
   * The scrolling ground itself, for a caller that keeps the shell mounted
   * across screens and has to put the scroll back at the top when the screen
   * under it changes (see Start).
   */
  ref?: Ref<HTMLDivElement>
}

// Fine noise laid over the whole ground in soft light, so the aurora and the
// glow never band and the surface reads as a material rather than a fill.
const GRAIN =
  "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='180' height='180'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.8' numOctaves='3' stitchTiles='stitch'/%3E%3CfeColorMatrix values='1 0 0 0 0 1 0 0 0 0 1 0 0 0 0 0 0 0 0 1'/%3E%3C/filter%3E%3Crect width='180' height='180' filter='url(%23n)'/%3E%3C/svg%3E\")"

// The shared full-height, centered auth ground: a near-white paper
// (`bg-ground`, themed for light and dark) with an aurora of soft colour
// drifting in its corners, under a film of grain, and a max-560px centered
// column on it. The white pooled behind the mascot is the mascot's own (see
// MascotStage) and is painted on this ground, over the aurora and under the
// grain.
// "Back" sits top-left, where every stepped flow puts it, clear of the content
// it steps away from; the footer strip is opt-in. Reused by the lock, setup
// and restore screens.
export default function AuthShell({ children, onBack, footer, fill, style, ref }: Props) {
  const { t } = useTranslation()
  // A flow with a step to go back to takes Android's Back as its own control.
  useBack(() => onBack?.(), onBack !== undefined)
  return (
    // The scroller, and the one stacking context the ground's layers are
    // ordered in (`isolate`), so they sit over its paint and under everything
    // else on it.
    <div
      ref={ref}
      style={style}
      className="relative isolate h-full overflow-x-hidden overflow-y-auto overscroll-contain bg-app bg-ground text-text select-none"
    >
      {/*
        Compact narrows the gutters, pads past the notch by a nav bar's height
        (so the centered column never lays over "Back") and past the home
        indicator by the footer's height when there is one. The column then
        centers with `my-auto` rather than `justify-center`, which keeps it
        scrollable instead of clipped when it still does not fit. At md: — the
        same 768px the shell switches on — the gutters widen, and the lock
        screen (the one with a footer) keeps clear of the traffic lights above
        and the footer below, which sets it a touch over the window's centre.

        Nothing here clips: a menu dropped from the column (the lockbox
        picker's) may run past the bottom, and the scroller has to reach it.
      */}
      <div
        className={cx(
          'relative flex min-h-full flex-col items-center px-5 pt-[calc(var(--safe-top)+2.75rem)] md:px-10',
          footer
            ? 'pb-[calc(var(--safe-bottom)+3.25rem)] md:pt-[52px] md:pb-[76px]'
            : 'pb-(--safe-bottom) md:pt-0 md:pb-0'
        )}
      >
        <Aurora />
        {/*
          Lock/setup/restore render without the Header, so without this strip
          the window has no drag region at all on these screens. It matches
          the Header's 38px height and sits under the traffic lights. It is
          painted before the panel below, so any panel content that reaches
          into the top strip keeps its own clicks -- only bare background
          drags the window.
        */}
        <div
          data-tauri-drag-region
          className="absolute inset-x-0 top-0 h-[38px]"
        />

        {/* Under the drag strip and the traffic lights on desktop; a nav bar's
            height into the safe area on a phone. */}
        {onBack && (
          <button
            type="button"
            data-testid="go-back-button"
            onClick={onBack}
            className={`absolute left-3 top-[calc(var(--safe-top)+0.5rem)] flex h-7 cursor-pointer items-center gap-1 rounded-sm border-0 bg-transparent pl-1.5 pr-2.5 ${LABEL} transition-colors hover:bg-hover hover:text-text md:left-4 md:top-11`}
          >
            <Back width="11" className="[&_path]:fill-current" />
            {t('Back')}
          </button>
        )}

        <div
          className={cx(
            'relative w-[560px] max-w-full',
            fill ? 'flex flex-1 flex-col' : 'my-auto'
          )}
        >
          {children}
        </div>

        {/* After the column, so it lies over the glow the column's mascot
            paints at the same depth. */}
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 -z-1 bg-size-[180px_180px] opacity-(--ground-grain) mix-blend-soft-light"
          style={{ backgroundImage: GRAIN }}
        />
      </div>

      {footer && (
        // Over a home indicator, as the compact tab bar is, but above a
        // navigation bar with buttons on it. At md: the root already stands
        // clear of both, and the strip lifts off the window's edge.
        <div className="absolute inset-x-0 bottom-(--bar-bottom) flex h-13 items-center justify-center text-shadow-press md:bottom-[18px] md:h-7">
          <VaultFooter />
        </div>
      )}
      {/* The lock and setup screens' notices, such as a failed pick; `Main`
          mounts its own. */}
      <NoticeToast />
    </div>
  )
}
