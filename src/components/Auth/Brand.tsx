import Mascot, { type MascotState } from '@/components/elements/Mascot'
import MascotStage from '@/components/elements/MascotStage'
import Wordmark from '@/components/elements/Wordmark'
import { cx } from '@/utils/cx'

interface Props {
  state: MascotState
  gaze: number
  /**
   * The mascot's measure. 100px where the masthead has a window to itself;
   * the phone's lock screen sets its own and steps it down while the keyboard
   * is up, so the card under it keeps the centre of what is left.
   */
  size?: number
  /** The gap to whatever follows — see below for the default. */
  className?: string
}

// The lock screen's masthead: the mascot on its stage with the wordmark under
// it. The gap between them holds the mascot's shadow, but stays well under
// the gap to whatever follows (42px), so the two group as one mark rather
// than as a figure and a caption. The mascot's hover, cheer and shake happen
// above the name, which never moves.
export default function Brand({ state, gaze, size = 100, className = 'mb-[42px]' }: Props) {
  return (
    <div className={cx('flex flex-col items-center', className)}>
      <MascotStage size={size} state={state}>
        <Mascot float state={state} gaze={gaze} size={size} />
      </MascotStage>
      <Wordmark className="mt-3" />
    </div>
  )
}
